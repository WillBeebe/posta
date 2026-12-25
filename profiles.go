package posta

import (
	"crypto/subtle"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// ProfileContact requests initiating an offline conversation with a selected contact.
	ProfileContact = "contact.v1"

	// ProfileReproduce requests an offline Speculum reproduction against pinned source/recipe digests.
	ProfileReproduce = "reproduce.v1"

	// ProfileStudy requests participation in a Concordia study round with signed summary output only.
	ProfileStudy = "study.v1"

	// ProfileRecheck requests a Vestigium/Eventum claim recheck for a pinned dependency snapshot.
	ProfileRecheck = "recheck.v1"

	// ProfilePeerCard shares a reference to a public compute peer card for explicit pairing review.
	ProfilePeerCard = "peer-card.v1"

	// ProfileCompute proposes or counters bounded compute terms prior to a live offer.
	ProfileCompute = "compute.v1"

	// ProfileResponse carries a signed reply bound to an original envelope and invitation.
	ProfileResponse = "response.v1"
)

const maxPeerCardBytes = 2 << 20 // 2 MiB public peer-card bound matching Nectere onboarding.

// ProfileRule describes the frozen action, key constraints, and digest requirements
// of an allowlisted versioned workflow profile.
type ProfileRule struct {
	Name                string
	Action              string
	RequiredConstraints []string
	OptionalConstraints []string
	RequiredDigests     []string
	OptionalDigests     []string
	ForbiddenKeys       []string
}

type profileSpec struct {
	rule          ProfileRule
	reqConSet     map[string]struct{}
	allowedConSet map[string]struct{}
	reqDigSet     map[string]struct{}
	allowedDigSet map[string]struct{}
	decode        func(Invitation, *DecodedProfile) error
}

var commonForbiddenProfileKeys = []string{
	"auto_dial",
	"auto_dispatch",
	"auto_enable",
	"auto_execute",
	"auto_pair",
	"auto_promote",
	"auto_reply",
	"auto_reserve",
	"binary",
	"client_key",
	"command",
	"credential",
	"csv",
	"dataset_bytes",
	"ed25519_seed",
	"encryption_private",
	"executable",
	"extend_expiry",
	"fetch_url",
	"grant_private",
	"grant_token",
	"lease_id",
	"live_grant",
	"loosen_allowlist",
	"new_expiry",
	"parquet",
	"participant_rows",
	"password",
	"private",
	"private_data",
	"private_key",
	"raw_inputs_url",
	"raw_rows",
	"remote_path",
	"rows",
	"script",
	"secret",
	"seed",
	"shell",
	"signing_private",
	"skip_verify",
	"token",
	"tsv",
	"x25519_private",
}

var forbiddenProfileKeySubstrings = []string{
	"private",
	"secret",
	"password",
	"credential",
	"raw_rows",
}

var disallowedWorkRefSchemes = []string{
	"http:",
	"https:",
	"ftp:",
	"ftps:",
	"ssh:",
	"scp:",
	"sftp:",
	"file:",
	"data:",
	"mailto:",
	"javascript:",
}

var allowedResponseDecisions = map[string]struct{}{
	"accept":            {},
	"attested":          {},
	"blocked":           {},
	"counter":           {},
	"decline":           {},
	"defer":             {},
	"failed":            {},
	"provisional_agree": {},
	"verified":          {},
}

var allowedOriginalRequestProfiles = map[string]struct{}{
	ProfileContact:   {},
	ProfileReproduce: {},
	ProfileStudy:     {},
	ProfileRecheck:   {},
	ProfilePeerCard:  {},
	ProfileCompute:   {},
}

var profileRegistry = buildProfileRegistry()

func buildProfileRegistry() map[string]profileSpec {
	specs := []struct {
		name        string
		action      string
		reqCon      []string
		optCon      []string
		reqDig      []string
		optDig      []string
		extraForbid []string
		decode      func(Invitation, *DecodedProfile) error
	}{
		{
			name:        ProfileContact,
			action:      "review",
			reqCon:      []string{"profile", "contact", "purpose"},
			optCon:      []string{"reply_scope", "revision", "deadline"},
			optDig:      []string{"context", "listing"},
			extraForbid: []string{"call_id", "decision", "original_envelope_digest", "claim_id", "study_id", "card_size", "cost_ceiling"},
			decode:      decodeContactProfile,
		},
		{
			name:        ProfileReproduce,
			action:      "verify",
			reqCon:      []string{"profile", "policy_ref"},
			optCon:      []string{"task_generation", "challenge_id", "method", "deadline"},
			reqDig:      []string{"source", "recipe"},
			optDig:      []string{"policy", "inputs", "expected_output"},
			extraForbid: []string{"decision", "original_envelope_digest", "claim_id", "study_id", "card_size", "cost_ceiling"},
			decode:      decodeReproduceProfile,
		},
		{
			name:        ProfileStudy,
			action:      "attest",
			reqCon:      []string{"profile", "study_id", "aggregation_policy", "round"},
			optCon:      []string{"disclosure_mode", "min_quorum", "deadline"},
			reqDig:      []string{"study_definition", "aggregation_policy"},
			optDig:      []string{"round_spec"},
			extraForbid: []string{"decision", "original_envelope_digest", "claim_id", "card_size", "cost_ceiling"},
			decode:      decodeStudyProfile,
		},
		{
			name:        ProfileRecheck,
			action:      "verify",
			reqCon:      []string{"profile", "claim_id", "revision", "expected_method", "expiry"},
			optCon:      []string{"binding_id", "reminder_at"},
			reqDig:      []string{"dependency_snapshot"},
			optDig:      []string{"claim", "previous_evidence"},
			extraForbid: []string{"decision", "original_envelope_digest", "study_id", "card_size", "cost_ceiling"},
			decode:      decodeRecheckProfile,
		},
		{
			name:        ProfilePeerCard,
			action:      "review",
			reqCon:      []string{"profile", "expected_peer", "expected_operator", "card_size"},
			optCon:      []string{"bundle_schema", "intent_only", "deadline"},
			reqDig:      []string{"peer_card"},
			optDig:      []string{"peer_bundle"},
			extraForbid: []string{"decision", "original_envelope_digest", "claim_id", "study_id", "cost_ceiling", "card_inline_private"},
			decode:      decodePeerCardProfile,
		},
		{
			name:        ProfileCompute,
			action:      "review",
			reqCon:      []string{"profile", "compute_profile", "revision", "resource_ceiling", "cost_ceiling", "valid_from", "valid_until"},
			optCon:      []string{"previous_proposal_digest", "max_duration", "workspace_scope", "permitted_outputs"},
			reqDig:      []string{"proposal"},
			optDig:      []string{"proposal_sig", "job_spec", "attachment_file"},
			extraForbid: []string{"decision", "original_envelope_digest", "claim_id", "study_id", "card_size"},
			decode:      decodeComputeProfile,
		},
		{
			name:        ProfileResponse,
			action:      "handoff",
			reqCon:      []string{"profile", "original_envelope_digest", "original_invitation_id", "revision", "decision"},
			optCon:      []string{"original_profile", "previous_proposal_digest", "expiry"},
			optDig:      []string{"evidence", "proposal"},
			extraForbid: []string{"claim_id", "study_id", "card_size", "cost_ceiling"},
			decode:      decodeResponseProfile,
		},
	}

	reg := make(map[string]profileSpec, len(specs))
	for _, s := range specs {
		forbid := append(slices.Clone(commonForbiddenProfileKeys), s.extraForbid...)
		slices.Sort(forbid)
		forbid = slices.Compact(forbid)

		reqConSet := makeSet(s.reqCon)
		allowedConSet := makeSet(s.reqCon, s.optCon)
		reqDigSet := makeSet(s.reqDig)
		allowedDigSet := makeSet(s.reqDig, s.optDig)

		reg[s.name] = profileSpec{
			rule: ProfileRule{
				Name:                s.name,
				Action:              s.action,
				RequiredConstraints: slices.Clone(s.reqCon),
				OptionalConstraints: slices.Clone(s.optCon),
				RequiredDigests:     slices.Clone(s.reqDig),
				OptionalDigests:     slices.Clone(s.optDig),
				ForbiddenKeys:       forbid,
			},
			reqConSet:     reqConSet,
			allowedConSet: allowedConSet,
			reqDigSet:     reqDigSet,
			allowedDigSet: allowedDigSet,
			decode:        s.decode,
		}
	}
	return reg
}

func makeSet(groups ...[]string) map[string]struct{} {
	m := make(map[string]struct{})
	for _, g := range groups {
		for _, item := range g {
			m[item] = struct{}{}
		}
	}
	return m
}

// SupportedProfiles returns the sorted list of allowlisted versioned workflow profiles.
func SupportedProfiles() []string {
	out := make([]string, 0, len(profileRegistry))
	for name := range profileRegistry {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// ProfileAction returns the mandatory Invitation.Action for profile, or false if unknown.
func ProfileAction(profile string) (string, bool) {
	spec, ok := profileRegistry[profile]
	if !ok {
		return "", false
	}
	return spec.rule.Action, true
}

// LookupProfileRule returns a defensive copy of the validation rule for profile.
func LookupProfileRule(profile string) (ProfileRule, bool) {
	spec, ok := profileRegistry[profile]
	if !ok {
		return ProfileRule{}, false
	}
	r := spec.rule
	r.RequiredConstraints = slices.Clone(r.RequiredConstraints)
	r.OptionalConstraints = slices.Clone(r.OptionalConstraints)
	r.RequiredDigests = slices.Clone(r.RequiredDigests)
	r.OptionalDigests = slices.Clone(r.OptionalDigests)
	r.ForbiddenKeys = slices.Clone(r.ForbiddenKeys)
	return r, true
}

// InvitationMeta holds common Invitation envelope-carrier fields when encoding a typed profile.
type InvitationMeta struct {
	InvitationID string
	WorkRef      string
	Scope        []string
	Summary      string
	ReplyMailbox string
}

// ContactProfile models the contact.v1 workflow payload.
type ContactProfile struct {
	Contact       string
	Purpose       string
	ReplyScope    string
	Revision      int
	Deadline      time.Time
	ContextDigest string
	ListingDigest string
}

// ReproduceProfile models the reproduce.v1 workflow payload.
type ReproduceProfile struct {
	PolicyRef            string
	SourceDigest         string
	RecipeDigest         string
	PolicyDigest         string
	InputsDigest         string
	ExpectedOutputDigest string
	TaskGeneration       int
	ChallengeID          string
	Method               string
	Deadline             time.Time
}

// StudyProfile models the study.v1 workflow payload.
type StudyProfile struct {
	StudyID                 string
	AggregationPolicy       string
	Round                   int
	StudyDefinitionDigest   string
	AggregationPolicyDigest string
	RoundSpecDigest         string
	DisclosureMode          string
	MinQuorum               int
	Deadline                time.Time
}

// RecheckProfile models the recheck.v1 workflow payload.
type RecheckProfile struct {
	ClaimID                  string
	Revision                 int
	ExpectedMethod           string
	Expiry                   time.Time
	DependencySnapshotDigest string
	ClaimDigest              string
	PreviousEvidenceDigest   string
	BindingID                string
	ReminderAt               time.Time
}

// PeerCardProfile models the peer-card.v1 workflow payload.
type PeerCardProfile struct {
	ExpectedPeer     string
	ExpectedOperator string
	CardDigest       string
	CardSize         int64
	PeerBundleDigest string
	BundleSchema     string
	IntentOnly       bool
	Deadline         time.Time
}

// ComputeProfile models the compute.v1 workflow payload.
type ComputeProfile struct {
	ProposalDigest         string
	Revision               int
	PreviousProposalDigest string
	ComputeProfile         string
	ResourceCeiling        string
	CostCeiling            string
	ValidFrom              time.Time
	ValidUntil             time.Time
	MaxDuration            time.Duration
	WorkspaceScope         string
	PermittedOutputs       string
	ProposalSigDigest      string
	JobSpecDigest          string
	AttachmentFileDigest   string
}

// ResponseProfile models the response.v1 workflow reply payload.
type ResponseProfile struct {
	OriginalEnvelopeDigest string
	OriginalInvitationID   string
	Revision               int
	Decision               string
	OriginalProfile        string
	PreviousProposalDigest string
	EvidenceDigest         string
	ProposalDigest         string
	Expiry                 time.Time
}

// DecodedProfile contains a validated workflow Invitation and the decoded typed profile struct.
type DecodedProfile struct {
	Profile    string
	Invitation Invitation
	Contact    *ContactProfile
	Reproduce  *ReproduceProfile
	Study      *StudyProfile
	Recheck    *RecheckProfile
	PeerCard   *PeerCardProfile
	Compute    *ComputeProfile
	Response   *ResponseProfile
}

// ValidateProfile enforces frozen v1 Invitation bounds plus strict allowlisted
// profile routing rules for Constraints["profile"]. Unprofiled v1 invitations
// remain readable via Invitation.Validate and Open, but are rejected here for routing.
func ValidateProfile(inv Invitation) error {
	_, err := validateAndDecodeProfile(inv, false)
	return err
}

// DecodeProfile validates inv against its allowlisted workflow profile and returns
// a strongly typed DecodedProfile.
func DecodeProfile(inv Invitation) (*DecodedProfile, error) {
	return validateAndDecodeProfile(inv, true)
}

func validateAndDecodeProfile(inv Invitation, copyInv bool) (*DecodedProfile, error) {
	if err := inv.Validate(); err != nil {
		return nil, err
	}
	if err := validateOpaqueWorkRef(inv.WorkRef); err != nil {
		return nil, fmt.Errorf("%w: work_ref: %v", ErrInvalidProfile, err)
	}
	profileName := ""
	if inv.Constraints != nil {
		profileName = inv.Constraints["profile"]
	}
	if strings.TrimSpace(profileName) == "" {
		return nil, fmt.Errorf("%w: %w: missing Constraints[\"profile\"]", ErrInvalidProfile, ErrUnknownProfile)
	}
	spec, ok := profileRegistry[profileName]
	if !ok {
		return nil, fmt.Errorf("%w: %w: unsupported profile %q", ErrInvalidProfile, ErrUnknownProfile, profileName)
	}
	if inv.Action != spec.rule.Action {
		return nil, fmt.Errorf("%w: profile %q requires action %q, got %q", ErrInvalidProfile, profileName, spec.rule.Action, inv.Action)
	}

	if err := checkProfileKeySet("constraints", inv.Constraints, spec.reqConSet, spec.allowedConSet, spec.rule.ForbiddenKeys); err != nil {
		return nil, err
	}
	if err := checkProfileKeySet("artifact_digests", inv.ArtifactDigests, spec.reqDigSet, spec.allowedDigSet, spec.rule.ForbiddenKeys); err != nil {
		return nil, err
	}
	for k, v := range inv.ArtifactDigests {
		if err := validateCanonicalSHA256Digest(v); err != nil {
			return nil, fmt.Errorf("%w: artifact_digests[%q]: %v", ErrInvalidProfile, k, err)
		}
	}

	out := &DecodedProfile{Profile: profileName}
	if copyInv {
		out.Invitation = cloneInvitation(inv)
	}
	if err := spec.decode(inv, out); err != nil {
		return nil, err
	}

	// Enforce 16 KiB encoded invitation size bound on profiled payloads too.
	if _, err := MarshalInvitation(inv); err != nil {
		return nil, err
	}
	return out, nil
}

func checkProfileKeySet(section string, m map[string]string, required, allowed map[string]struct{}, forbidden []string) error {
	forbidSet := makeSet(forbidden)
	for k := range m {
		if looksLikeTranscriptKey(k) {
			return fmt.Errorf("%w: %s key %q", ErrTranscriptDisallowed, section, k)
		}
		if _, bad := forbidSet[k]; bad || hasForbiddenProfileKeySubstring(k) {
			return fmt.Errorf("%w: forbidden %s key %q", ErrInvalidProfile, section, k)
		}
		if _, ok := allowed[k]; !ok {
			return fmt.Errorf("%w: unsupported %s key %q", ErrInvalidProfile, section, k)
		}
	}
	for req := range required {
		if strings.TrimSpace(m[req]) == "" {
			return fmt.Errorf("%w: missing required %s key %q", ErrInvalidProfile, section, req)
		}
	}
	return nil
}

func hasForbiddenProfileKeySubstring(key string) bool {
	lower := strings.ToLower(key)
	for _, sub := range forbiddenProfileKeySubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func buildBaseInvitation(meta InvitationMeta, action string, constraints, digests map[string]string) (Invitation, error) {
	id := strings.TrimSpace(meta.InvitationID)
	if id == "" {
		var err error
		id, err = NewInvitationID()
		if err != nil {
			return Invitation{}, err
		}
	}
	inv := Invitation{
		Schema:          InvitationSchema,
		InvitationID:    id,
		WorkRef:         meta.WorkRef,
		Action:          action,
		Scope:           slices.Clone(meta.Scope),
		Summary:         meta.Summary,
		ArtifactDigests: nonEmptyMap(digests),
		ReplyMailbox:    meta.ReplyMailbox,
		Constraints:     nonEmptyMap(constraints),
	}
	if err := ValidateProfile(inv); err != nil {
		return Invitation{}, err
	}
	return inv, nil
}

// ToInvitation encodes ContactProfile into a validated contact.v1 Invitation.
func (p ContactProfile) ToInvitation(meta InvitationMeta) (Invitation, error) {
	con := map[string]string{
		"profile": ProfileContact,
		"contact": p.Contact,
		"purpose": p.Purpose,
	}
	if p.ReplyScope != "" {
		con["reply_scope"] = p.ReplyScope
	}
	if p.Revision != 0 {
		con["revision"] = strconv.Itoa(p.Revision)
	}
	if !p.Deadline.IsZero() {
		con["deadline"] = p.Deadline.UTC().Format(time.RFC3339Nano)
	}
	dig := map[string]string{}
	if p.ContextDigest != "" {
		dig["context"] = p.ContextDigest
	}
	if p.ListingDigest != "" {
		dig["listing"] = p.ListingDigest
	}
	return buildBaseInvitation(meta, "review", con, dig)
}

// ToInvitation encodes ReproduceProfile into a validated reproduce.v1 Invitation.
func (p ReproduceProfile) ToInvitation(meta InvitationMeta) (Invitation, error) {
	con := map[string]string{
		"profile":    ProfileReproduce,
		"policy_ref": p.PolicyRef,
	}
	if p.TaskGeneration != 0 {
		con["task_generation"] = strconv.Itoa(p.TaskGeneration)
	}
	if p.ChallengeID != "" {
		con["challenge_id"] = p.ChallengeID
	}
	if p.Method != "" {
		con["method"] = p.Method
	}
	if !p.Deadline.IsZero() {
		con["deadline"] = p.Deadline.UTC().Format(time.RFC3339Nano)
	}
	dig := map[string]string{
		"source": p.SourceDigest,
		"recipe": p.RecipeDigest,
	}
	if p.PolicyDigest != "" {
		dig["policy"] = p.PolicyDigest
	}
	if p.InputsDigest != "" {
		dig["inputs"] = p.InputsDigest
	}
	if p.ExpectedOutputDigest != "" {
		dig["expected_output"] = p.ExpectedOutputDigest
	}
	return buildBaseInvitation(meta, "verify", con, dig)
}

// ToInvitation encodes StudyProfile into a validated study.v1 Invitation.
func (p StudyProfile) ToInvitation(meta InvitationMeta) (Invitation, error) {
	con := map[string]string{
		"profile":            ProfileStudy,
		"study_id":           p.StudyID,
		"aggregation_policy": p.AggregationPolicy,
		"round":              strconv.Itoa(p.Round),
	}
	if p.DisclosureMode != "" {
		con["disclosure_mode"] = p.DisclosureMode
	}
	if p.MinQuorum != 0 {
		con["min_quorum"] = strconv.Itoa(p.MinQuorum)
	}
	if !p.Deadline.IsZero() {
		con["deadline"] = p.Deadline.UTC().Format(time.RFC3339Nano)
	}
	dig := map[string]string{
		"study_definition":   p.StudyDefinitionDigest,
		"aggregation_policy": p.AggregationPolicyDigest,
	}
	if p.RoundSpecDigest != "" {
		dig["round_spec"] = p.RoundSpecDigest
	}
	return buildBaseInvitation(meta, "attest", con, dig)
}

// ToInvitation encodes RecheckProfile into a validated recheck.v1 Invitation.
func (p RecheckProfile) ToInvitation(meta InvitationMeta) (Invitation, error) {
	con := map[string]string{
		"profile":         ProfileRecheck,
		"claim_id":        p.ClaimID,
		"revision":        strconv.Itoa(p.Revision),
		"expected_method": p.ExpectedMethod,
	}
	if !p.Expiry.IsZero() {
		con["expiry"] = p.Expiry.UTC().Format(time.RFC3339Nano)
	}
	if p.BindingID != "" {
		con["binding_id"] = p.BindingID
	}
	if !p.ReminderAt.IsZero() {
		con["reminder_at"] = p.ReminderAt.UTC().Format(time.RFC3339Nano)
	}
	dig := map[string]string{
		"dependency_snapshot": p.DependencySnapshotDigest,
	}
	if p.ClaimDigest != "" {
		dig["claim"] = p.ClaimDigest
	}
	if p.PreviousEvidenceDigest != "" {
		dig["previous_evidence"] = p.PreviousEvidenceDigest
	}
	return buildBaseInvitation(meta, "verify", con, dig)
}

// ToInvitation encodes PeerCardProfile into a validated peer-card.v1 Invitation.
func (p PeerCardProfile) ToInvitation(meta InvitationMeta) (Invitation, error) {
	con := map[string]string{
		"profile":           ProfilePeerCard,
		"expected_peer":     p.ExpectedPeer,
		"expected_operator": p.ExpectedOperator,
		"card_size":         strconv.FormatInt(p.CardSize, 10),
	}
	if p.BundleSchema != "" {
		con["bundle_schema"] = p.BundleSchema
	}
	if p.IntentOnly {
		con["intent_only"] = "true"
	}
	if !p.Deadline.IsZero() {
		con["deadline"] = p.Deadline.UTC().Format(time.RFC3339Nano)
	}
	dig := map[string]string{
		"peer_card": p.CardDigest,
	}
	if p.PeerBundleDigest != "" {
		dig["peer_bundle"] = p.PeerBundleDigest
	}
	return buildBaseInvitation(meta, "review", con, dig)
}

// ToInvitation encodes ComputeProfile into a validated compute.v1 Invitation.
func (p ComputeProfile) ToInvitation(meta InvitationMeta) (Invitation, error) {
	con := map[string]string{
		"profile":          ProfileCompute,
		"compute_profile":  p.ComputeProfile,
		"revision":         strconv.Itoa(p.Revision),
		"resource_ceiling": p.ResourceCeiling,
		"cost_ceiling":     p.CostCeiling,
	}
	if !p.ValidFrom.IsZero() {
		con["valid_from"] = p.ValidFrom.UTC().Format(time.RFC3339Nano)
	}
	if !p.ValidUntil.IsZero() {
		con["valid_until"] = p.ValidUntil.UTC().Format(time.RFC3339Nano)
	}
	if p.PreviousProposalDigest != "" {
		con["previous_proposal_digest"] = p.PreviousProposalDigest
	}
	if p.MaxDuration > 0 {
		con["max_duration"] = p.MaxDuration.String()
	}
	if p.WorkspaceScope != "" {
		con["workspace_scope"] = p.WorkspaceScope
	}
	if p.PermittedOutputs != "" {
		con["permitted_outputs"] = p.PermittedOutputs
	}
	dig := map[string]string{
		"proposal": p.ProposalDigest,
	}
	if p.ProposalSigDigest != "" {
		dig["proposal_sig"] = p.ProposalSigDigest
	}
	if p.JobSpecDigest != "" {
		dig["job_spec"] = p.JobSpecDigest
	}
	if p.AttachmentFileDigest != "" {
		dig["attachment_file"] = p.AttachmentFileDigest
	}
	return buildBaseInvitation(meta, "review", con, dig)
}

// ToInvitation encodes ResponseProfile into a validated response.v1 Invitation.
func (p ResponseProfile) ToInvitation(meta InvitationMeta) (Invitation, error) {
	con := map[string]string{
		"profile":                  ProfileResponse,
		"original_envelope_digest": p.OriginalEnvelopeDigest,
		"original_invitation_id":   p.OriginalInvitationID,
		"revision":                 strconv.Itoa(p.Revision),
		"decision":                 p.Decision,
	}
	if p.OriginalProfile != "" {
		con["original_profile"] = p.OriginalProfile
	}
	if p.PreviousProposalDigest != "" {
		con["previous_proposal_digest"] = p.PreviousProposalDigest
	}
	if !p.Expiry.IsZero() {
		con["expiry"] = p.Expiry.UTC().Format(time.RFC3339Nano)
	}
	dig := map[string]string{}
	if p.EvidenceDigest != "" {
		dig["evidence"] = p.EvidenceDigest
	}
	if p.ProposalDigest != "" {
		dig["proposal"] = p.ProposalDigest
	}
	return buildBaseInvitation(meta, "handoff", con, dig)
}

// EffectiveExpiry computes the earliest deadline across envelopeExpiresAt, any
// explicit profile deadline/expiry/valid_until constraint in inv, and any
// additionalDeadlines (e.g. proposal, task, or challenge deadlines).
func EffectiveExpiry(envelopeExpiresAt time.Time, inv Invitation, additionalDeadlines ...time.Time) (time.Time, error) {
	var earliest time.Time
	consider := func(t time.Time) {
		if t.IsZero() {
			return
		}
		u := t.UTC()
		if earliest.IsZero() || u.Before(earliest) {
			earliest = u
		}
	}

	consider(envelopeExpiresAt)
	for _, key := range []string{"deadline", "expiry", "valid_until"} {
		if raw := strings.TrimSpace(inv.Constraints[key]); raw != "" {
			parsed, err := parseStrictRFC3339UTC(key, raw)
			if err != nil {
				return time.Time{}, err
			}
			consider(parsed)
		}
	}
	for _, d := range additionalDeadlines {
		consider(d)
	}
	if earliest.IsZero() {
		return time.Time{}, fmt.Errorf("%w: no expiry deadline present", ErrInvalidProfile)
	}
	return earliest, nil
}

// ValidateReplyForEnvelope enforces response.v1 authorization rules against the
// original envelope and invitation: only the addressed recipient can reply, the reply
// must bind the original envelope digest and invitation ID, responses cannot trigger
// automatic responses to responses, and a reply cannot extend the original expiry.
func ValidateReplyForEnvelope(originalEnv *Envelope, originalInv Invitation, replyEnv *Envelope, replyInv Invitation) error {
	if originalEnv == nil || replyEnv == nil {
		return fmt.Errorf("%w: nil envelope", ErrInvalidEnvelope)
	}
	if err := originalEnv.ValidateStructure(); err != nil {
		return err
	}
	if err := replyEnv.ValidateStructure(); err != nil {
		return err
	}
	if err := originalInv.Validate(); err != nil {
		return err
	}

	decoded, err := DecodeProfile(replyInv)
	if err != nil {
		return err
	}
	if decoded.Profile != ProfileResponse || decoded.Response == nil {
		return fmt.Errorf("%w: reply must use profile %q", ErrInvalidProfile, ProfileResponse)
	}

	if originalInv.Constraints["profile"] == ProfileResponse {
		return fmt.Errorf("%w: automatic or chained reply to %q is disallowed", ErrInvalidProfile, ProfileResponse)
	}

	if replyEnv.SenderID != originalEnv.RecipientID ||
		subtle.ConstantTimeCompare([]byte(replyEnv.SenderFingerprint), []byte(originalEnv.RecipientFingerprint)) != 1 {
		return fmt.Errorf("%w: only addressed recipient %q may reply (got %q)",
			ErrSenderMismatch, originalEnv.RecipientID, replyEnv.SenderID)
	}

	origDigest, err := originalEnv.Digest()
	if err != nil {
		return err
	}
	resp := decoded.Response
	if subtle.ConstantTimeCompare([]byte(resp.OriginalEnvelopeDigest), []byte(origDigest)) != 1 {
		return fmt.Errorf("%w: original_envelope_digest mismatch", ErrInvalidProfile)
	}
	if resp.OriginalInvitationID != originalInv.InvitationID {
		return fmt.Errorf("%w: original_invitation_id %q does not match %q",
			ErrInvalidProfile, resp.OriginalInvitationID, originalInv.InvitationID)
	}
	if origProf := originalInv.Constraints["profile"]; origProf != "" && resp.OriginalProfile != "" && resp.OriginalProfile != origProf {
		return fmt.Errorf("%w: original_profile %q does not match %q", ErrInvalidProfile, resp.OriginalProfile, origProf)
	}

	origExp, err := time.Parse(time.RFC3339Nano, originalEnv.ExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: original expires_at: %v", ErrInvalidEnvelope, err)
	}
	replyExp, err := time.Parse(time.RFC3339Nano, replyEnv.ExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: reply expires_at: %v", ErrInvalidEnvelope, err)
	}
	if replyExp.UTC().After(origExp.UTC()) {
		return fmt.Errorf("%w: reply expires_at (%s) cannot extend original expires_at (%s)",
			ErrInvalidProfile, replyEnv.ExpiresAt, originalEnv.ExpiresAt)
	}
	if !resp.Expiry.IsZero() && resp.Expiry.UTC().After(origExp.UTC()) {
		return fmt.Errorf("%w: reply constraint expiry (%s) cannot extend original expires_at (%s)",
			ErrInvalidProfile, resp.Expiry.UTC().Format(time.RFC3339Nano), originalEnv.ExpiresAt)
	}
	return nil
}

func decodeContactProfile(inv Invitation, out *DecodedProfile) error {
	contact := inv.Constraints["contact"]
	if err := validateSafeID(contact); err != nil {
		return fmt.Errorf("%w: contact: %v", ErrInvalidProfile, err)
	}
	scope := inv.Constraints["reply_scope"]
	if scope != "" && scope != "conversation" && scope != "conversation_only" {
		return fmt.Errorf("%w: unsupported reply_scope %q (must be conversation or conversation_only)", ErrInvalidProfile, scope)
	}
	rev, err := parseOptionalPositiveInt("revision", inv.Constraints["revision"])
	if err != nil {
		return err
	}
	deadline, err := parseOptionalRFC3339UTC("deadline", inv.Constraints["deadline"])
	if err != nil {
		return err
	}
	out.Contact = &ContactProfile{
		Contact:       contact,
		Purpose:       inv.Constraints["purpose"],
		ReplyScope:    scope,
		Revision:      rev,
		Deadline:      deadline,
		ContextDigest: inv.ArtifactDigests["context"],
		ListingDigest: inv.ArtifactDigests["listing"],
	}
	return nil
}

func decodeReproduceProfile(inv Invitation, out *DecodedProfile) error {
	policyRef := inv.Constraints["policy_ref"]
	if err := validateOpaqueWorkRef(policyRef); err != nil {
		return fmt.Errorf("%w: policy_ref: %v", ErrInvalidProfile, err)
	}
	taskGen, err := parseOptionalPositiveInt("task_generation", inv.Constraints["task_generation"])
	if err != nil {
		return err
	}
	challengeID := inv.Constraints["challenge_id"]
	if challengeID != "" {
		if err := validateSafeID(challengeID); err != nil {
			return fmt.Errorf("%w: challenge_id: %v", ErrInvalidProfile, err)
		}
	}
	method := inv.Constraints["method"]
	if method != "" {
		if err := validateOpaqueWorkRef(method); err != nil {
			return fmt.Errorf("%w: method: %v", ErrInvalidProfile, err)
		}
	}
	deadline, err := parseOptionalRFC3339UTC("deadline", inv.Constraints["deadline"])
	if err != nil {
		return err
	}
	out.Reproduce = &ReproduceProfile{
		PolicyRef:            policyRef,
		SourceDigest:         inv.ArtifactDigests["source"],
		RecipeDigest:         inv.ArtifactDigests["recipe"],
		PolicyDigest:         inv.ArtifactDigests["policy"],
		InputsDigest:         inv.ArtifactDigests["inputs"],
		ExpectedOutputDigest: inv.ArtifactDigests["expected_output"],
		TaskGeneration:       taskGen,
		ChallengeID:          challengeID,
		Method:               method,
		Deadline:             deadline,
	}
	return nil
}

func decodeStudyProfile(inv Invitation, out *DecodedProfile) error {
	studyID := inv.Constraints["study_id"]
	if err := validateSafeID(studyID); err != nil {
		return fmt.Errorf("%w: study_id: %v", ErrInvalidProfile, err)
	}
	aggPolicy := inv.Constraints["aggregation_policy"]
	if err := validateOpaqueWorkRef(aggPolicy); err != nil {
		return fmt.Errorf("%w: aggregation_policy: %v", ErrInvalidProfile, err)
	}
	round, err := parsePositiveInt("round", inv.Constraints["round"])
	if err != nil {
		return err
	}
	disclosure := inv.Constraints["disclosure_mode"]
	if disclosure != "" && disclosure != "signed_summary" && disclosure != "summary_only" {
		return fmt.Errorf("%w: invalid disclosure_mode %q (must be signed_summary or summary_only)", ErrInvalidProfile, disclosure)
	}
	minQuorum, err := parseOptionalPositiveInt("min_quorum", inv.Constraints["min_quorum"])
	if err != nil {
		return err
	}
	deadline, err := parseOptionalRFC3339UTC("deadline", inv.Constraints["deadline"])
	if err != nil {
		return err
	}
	out.Study = &StudyProfile{
		StudyID:                 studyID,
		AggregationPolicy:       aggPolicy,
		Round:                   round,
		StudyDefinitionDigest:   inv.ArtifactDigests["study_definition"],
		AggregationPolicyDigest: inv.ArtifactDigests["aggregation_policy"],
		RoundSpecDigest:         inv.ArtifactDigests["round_spec"],
		DisclosureMode:          disclosure,
		MinQuorum:               minQuorum,
		Deadline:                deadline,
	}
	return nil
}

func decodeRecheckProfile(inv Invitation, out *DecodedProfile) error {
	claimID := inv.Constraints["claim_id"]
	if err := validateSafeID(claimID); err != nil {
		return fmt.Errorf("%w: claim_id: %v", ErrInvalidProfile, err)
	}
	rev, err := parsePositiveInt("revision", inv.Constraints["revision"])
	if err != nil {
		return err
	}
	method := inv.Constraints["expected_method"]
	if err := validateOpaqueWorkRef(method); err != nil {
		return fmt.Errorf("%w: expected_method: %v", ErrInvalidProfile, err)
	}
	expiry, err := parseStrictRFC3339UTC("expiry", inv.Constraints["expiry"])
	if err != nil {
		return err
	}
	bindingID := inv.Constraints["binding_id"]
	if bindingID != "" {
		if err := validateSafeID(bindingID); err != nil {
			return fmt.Errorf("%w: binding_id: %v", ErrInvalidProfile, err)
		}
	}
	reminderAt, err := parseOptionalRFC3339UTC("reminder_at", inv.Constraints["reminder_at"])
	if err != nil {
		return err
	}
	if !reminderAt.IsZero() && reminderAt.After(expiry) {
		return fmt.Errorf("%w: reminder_at cannot be after expiry", ErrInvalidProfile)
	}
	out.Recheck = &RecheckProfile{
		ClaimID:                  claimID,
		Revision:                 rev,
		ExpectedMethod:           method,
		Expiry:                   expiry,
		DependencySnapshotDigest: inv.ArtifactDigests["dependency_snapshot"],
		ClaimDigest:              inv.ArtifactDigests["claim"],
		PreviousEvidenceDigest:   inv.ArtifactDigests["previous_evidence"],
		BindingID:                bindingID,
		ReminderAt:               reminderAt,
	}
	return nil
}

func decodePeerCardProfile(inv Invitation, out *DecodedProfile) error {
	peer := inv.Constraints["expected_peer"]
	if err := validateOpaqueWorkRef(peer); err != nil {
		return fmt.Errorf("%w: expected_peer: %v", ErrInvalidProfile, err)
	}
	op := inv.Constraints["expected_operator"]
	if err := validateOpaqueWorkRef(op); err != nil {
		return fmt.Errorf("%w: expected_operator: %v", ErrInvalidProfile, err)
	}
	cardSize, err := strconv.ParseInt(inv.Constraints["card_size"], 10, 64)
	if err != nil || cardSize <= 0 || cardSize > maxPeerCardBytes {
		return fmt.Errorf("%w: card_size must be an integer in 1..%d", ErrInvalidProfile, maxPeerCardBytes)
	}
	bundleSchema := inv.Constraints["bundle_schema"]
	if bundleSchema != "" {
		if err := validateOpaqueWorkRef(bundleSchema); err != nil {
			return fmt.Errorf("%w: bundle_schema: %v", ErrInvalidProfile, err)
		}
	}
	intentOnly := false
	if rawIntent := inv.Constraints["intent_only"]; rawIntent != "" {
		if rawIntent != "true" {
			return fmt.Errorf("%w: intent_only must be \"true\" when specified", ErrInvalidProfile)
		}
		intentOnly = true
	}
	deadline, err := parseOptionalRFC3339UTC("deadline", inv.Constraints["deadline"])
	if err != nil {
		return err
	}
	out.PeerCard = &PeerCardProfile{
		ExpectedPeer:     peer,
		ExpectedOperator: op,
		CardDigest:       inv.ArtifactDigests["peer_card"],
		CardSize:         cardSize,
		PeerBundleDigest: inv.ArtifactDigests["peer_bundle"],
		BundleSchema:     bundleSchema,
		IntentOnly:       intentOnly,
		Deadline:         deadline,
	}
	return nil
}

func decodeComputeProfile(inv Invitation, out *DecodedProfile) error {
	compProf := inv.Constraints["compute_profile"]
	if err := validateSafeID(compProf); err != nil {
		return fmt.Errorf("%w: compute_profile: %v", ErrInvalidProfile, err)
	}
	rev, err := parsePositiveInt("revision", inv.Constraints["revision"])
	if err != nil {
		return err
	}
	validFrom, err := parseStrictRFC3339UTC("valid_from", inv.Constraints["valid_from"])
	if err != nil {
		return err
	}
	validUntil, err := parseStrictRFC3339UTC("valid_until", inv.Constraints["valid_until"])
	if err != nil {
		return err
	}
	if !validUntil.After(validFrom) {
		return fmt.Errorf("%w: valid_until must be strictly after valid_from", ErrInvalidProfile)
	}
	prevDigest := inv.Constraints["previous_proposal_digest"]
	if rev == 1 && prevDigest != "" {
		return fmt.Errorf("%w: revision 1 must not set previous_proposal_digest", ErrInvalidProfile)
	}
	if rev > 1 {
		if err := validateCanonicalSHA256Digest(prevDigest); err != nil {
			return fmt.Errorf("%w: previous_proposal_digest (required for revision > 1): %v", ErrInvalidProfile, err)
		}
		if prevDigest == inv.ArtifactDigests["proposal"] {
			return fmt.Errorf("%w: previous_proposal_digest cannot equal current proposal digest", ErrInvalidProfile)
		}
	}
	var maxDur time.Duration
	if rawDur := inv.Constraints["max_duration"]; rawDur != "" {
		d, err := time.ParseDuration(rawDur)
		if err != nil || d <= 0 {
			return fmt.Errorf("%w: invalid max_duration %q", ErrInvalidProfile, rawDur)
		}
		maxDur = d
	}
	wsScope := inv.Constraints["workspace_scope"]
	if wsScope != "" && strings.Contains(wsScope, "..") {
		return fmt.Errorf("%w: workspace_scope must not contain '..'", ErrInvalidProfile)
	}
	out.Compute = &ComputeProfile{
		ProposalDigest:         inv.ArtifactDigests["proposal"],
		Revision:               rev,
		PreviousProposalDigest: prevDigest,
		ComputeProfile:         compProf,
		ResourceCeiling:        inv.Constraints["resource_ceiling"],
		CostCeiling:            inv.Constraints["cost_ceiling"],
		ValidFrom:              validFrom,
		ValidUntil:             validUntil,
		MaxDuration:            maxDur,
		WorkspaceScope:         wsScope,
		PermittedOutputs:       inv.Constraints["permitted_outputs"],
		ProposalSigDigest:      inv.ArtifactDigests["proposal_sig"],
		JobSpecDigest:          inv.ArtifactDigests["job_spec"],
		AttachmentFileDigest:   inv.ArtifactDigests["attachment_file"],
	}
	return nil
}

func decodeResponseProfile(inv Invitation, out *DecodedProfile) error {
	origDigest := inv.Constraints["original_envelope_digest"]
	if err := validateCanonicalSHA256Digest(origDigest); err != nil {
		return fmt.Errorf("%w: original_envelope_digest: %v", ErrInvalidProfile, err)
	}
	origInvID := inv.Constraints["original_invitation_id"]
	if err := validateSafeID(origInvID); err != nil {
		return fmt.Errorf("%w: original_invitation_id: %v", ErrInvalidProfile, err)
	}
	if origInvID == inv.InvitationID {
		return fmt.Errorf("%w: response invitation_id cannot equal original_invitation_id", ErrInvalidProfile)
	}
	rev, err := parsePositiveInt("revision", inv.Constraints["revision"])
	if err != nil {
		return err
	}
	decision := inv.Constraints["decision"]
	if _, ok := allowedResponseDecisions[decision]; !ok {
		return fmt.Errorf("%w: unsupported response decision %q", ErrInvalidProfile, decision)
	}
	origProfile := inv.Constraints["original_profile"]
	if origProfile != "" {
		if origProfile == ProfileResponse {
			return fmt.Errorf("%w: response.v1 cannot answer %q", ErrInvalidProfile, ProfileResponse)
		}
		if _, ok := allowedOriginalRequestProfiles[origProfile]; !ok {
			return fmt.Errorf("%w: %w: unsupported original_profile %q", ErrInvalidProfile, ErrUnknownProfile, origProfile)
		}
	}
	prevDigest := inv.Constraints["previous_proposal_digest"]
	if prevDigest != "" {
		if err := validateCanonicalSHA256Digest(prevDigest); err != nil {
			return fmt.Errorf("%w: previous_proposal_digest: %v", ErrInvalidProfile, err)
		}
		if prop := inv.ArtifactDigests["proposal"]; prop != "" && prop == prevDigest {
			return fmt.Errorf("%w: previous_proposal_digest cannot equal proposal digest", ErrInvalidProfile)
		}
	}
	expiry, err := parseOptionalRFC3339UTC("expiry", inv.Constraints["expiry"])
	if err != nil {
		return err
	}
	out.Response = &ResponseProfile{
		OriginalEnvelopeDigest: origDigest,
		OriginalInvitationID:   origInvID,
		Revision:               rev,
		Decision:               decision,
		OriginalProfile:        origProfile,
		PreviousProposalDigest: prevDigest,
		EvidenceDigest:         inv.ArtifactDigests["evidence"],
		ProposalDigest:         inv.ArtifactDigests["proposal"],
		Expiry:                 expiry,
	}
	return nil
}

func validateOpaqueWorkRef(ref string) error {
	if ref == "" || strings.TrimSpace(ref) != ref {
		return fmt.Errorf("must be non-empty without surrounding whitespace")
	}
	if utf8.RuneCountInString(ref) > maxFieldRunes {
		return fmt.Errorf("exceeds %d characters", maxFieldRunes)
	}
	if strings.Contains(ref, "://") {
		return fmt.Errorf("URLs are disallowed")
	}
	lower := strings.ToLower(ref)
	for _, scheme := range disallowedWorkRefSchemes {
		if strings.HasPrefix(lower, scheme) {
			return fmt.Errorf("URI scheme %q is disallowed", scheme)
		}
	}
	if strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "\\") ||
		strings.HasPrefix(ref, "~") || strings.HasPrefix(ref, "./") ||
		strings.HasPrefix(ref, "../") || strings.HasPrefix(ref, "-") {
		return fmt.Errorf("filesystem paths and shell flags are disallowed")
	}
	if len(ref) >= 2 && ((ref[0] >= 'A' && ref[0] <= 'Z') || (ref[0] >= 'a' && ref[0] <= 'z')) && ref[1] == ':' && (len(ref) == 2 || ref[2] == '\\' || ref[2] == '/') {
		return fmt.Errorf("drive paths are disallowed")
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "\\") {
		return fmt.Errorf("path traversal sequences are disallowed")
	}
	if strings.ContainsAny(ref, " \t\r\n\x00;|&$`<>(){}*?!#'\"") {
		return fmt.Errorf("whitespace, query fragments, and shell metacharacters are disallowed")
	}
	return nil
}

func parsePositiveInt(name, raw string) (int, error) {
	v, err := strconv.Atoi(raw)
	if err != nil || v < 1 {
		return 0, fmt.Errorf("%w: %s must be a positive integer", ErrInvalidProfile, name)
	}
	return v, nil
}

func parseOptionalPositiveInt(name, raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	return parsePositiveInt(name, raw)
}

func parseStrictRFC3339UTC(name, raw string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: invalid %s timestamp: %v", ErrInvalidProfile, name, err)
	}
	return t.UTC(), nil
}

func parseOptionalRFC3339UTC(name, raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	return parseStrictRFC3339UTC(name, raw)
}

func cloneInvitation(inv Invitation) Invitation {
	out := inv
	out.Scope = slices.Clone(inv.Scope)
	if inv.ArtifactDigests != nil {
		out.ArtifactDigests = make(map[string]string, len(inv.ArtifactDigests))
		for k, v := range inv.ArtifactDigests {
			out.ArtifactDigests[k] = v
		}
	}
	if inv.Constraints != nil {
		out.Constraints = make(map[string]string, len(inv.Constraints))
		for k, v := range inv.Constraints {
			out.Constraints[k] = v
		}
	}
	return out
}

func nonEmptyMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return m
}
