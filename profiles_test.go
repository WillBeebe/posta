package posta

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWorkflowProfilesEncodeDecodeRoundTrip(t *testing.T) {
	alice, err := GenerateIdentity("alice-coordinator")
	if err != nil {
		t.Fatalf("GenerateIdentity alice: %v", err)
	}
	bob, err := GenerateIdentity("bob-peer")
	if err != nil {
		t.Fatalf("GenerateIdentity bob: %v", err)
	}

	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	shaA := "sha256:" + strings.Repeat("a", 64)
	shaB := "sha256:" + strings.Repeat("b", 64)
	shaC := "sha256:" + strings.Repeat("c", 64)
	shaD := "sha256:" + strings.Repeat("d", 64)

	cases := []struct {
		name  string
		build func() (Invitation, error)
		check func(*testing.T, *DecodedProfile)
	}{
		{
			name: ProfileContact,
			build: func() (Invitation, error) {
				return ContactProfile{
					Contact:       "bob-peer",
					Purpose:       "Coordinate offline Speculum review schedule",
					ReplyScope:    "conversation_only",
					Revision:      1,
					Deadline:      now.Add(2 * time.Hour),
					ListingDigest: shaA,
				}.ToInvitation(InvitationMeta{
					InvitationID: "inv-contact-1",
					WorkRef:      "posta:contact/bob-peer",
					Summary:      "Request offline conversation regarding review schedule",
					ReplyMailbox: "local://alice-coordinator/inbox",
				})
			},
			check: func(t *testing.T, dp *DecodedProfile) {
				if dp.Contact == nil || dp.Contact.Contact != "bob-peer" || dp.Contact.ReplyScope != "conversation_only" || dp.Contact.Revision != 1 {
					t.Fatalf("unexpected decoded contact: %+v", dp.Contact)
				}
			},
		},
		{
			name: ProfileReproduce,
			build: func() (Invitation, error) {
				return ReproduceProfile{
					PolicyRef:            "speculum:policy/deterministic-v1",
					SourceDigest:         shaA,
					RecipeDigest:         shaB,
					PolicyDigest:         shaC,
					TaskGeneration:       3,
					ChallengeID:          "chal-42",
					Method:               "speculum-v1",
					Deadline:             now.Add(4 * time.Hour),
					ExpectedOutputDigest: shaD,
				}.ToInvitation(InvitationMeta{
					InvitationID: "inv-repro-1",
					WorkRef:      "speculum:job/build-42",
					Scope:        []string{"cmd/app", "go.mod"},
					Summary:      "Reproduce pinned source and recipe build without network fetch",
				})
			},
			check: func(t *testing.T, dp *DecodedProfile) {
				if dp.Reproduce == nil || dp.Reproduce.TaskGeneration != 3 || dp.Reproduce.SourceDigest != shaA || dp.Reproduce.RecipeDigest != shaB {
					t.Fatalf("unexpected decoded reproduce: %+v", dp.Reproduce)
				}
			},
		},
		{
			name: ProfileStudy,
			build: func() (Invitation, error) {
				return StudyProfile{
					StudyID:                 "study-cohort-9",
					AggregationPolicy:       "concordia:policy/threshold-v1",
					Round:                   2,
					StudyDefinitionDigest:   shaA,
					AggregationPolicyDigest: shaB,
					DisclosureMode:          "signed_summary",
					MinQuorum:               3,
					Deadline:                now.Add(6 * time.Hour),
				}.ToInvitation(InvitationMeta{
					InvitationID: "inv-study-1",
					WorkRef:      "concordia:study/cohort-9-r2",
					Summary:      "Attest round 2 study summary under approved aggregation policy",
				})
			},
			check: func(t *testing.T, dp *DecodedProfile) {
				if dp.Study == nil || dp.Study.StudyID != "study-cohort-9" || dp.Study.Round != 2 || dp.Study.DisclosureMode != "signed_summary" || dp.Study.MinQuorum != 3 {
					t.Fatalf("unexpected decoded study: %+v", dp.Study)
				}
			},
		},
		{
			name: ProfileRecheck,
			build: func() (Invitation, error) {
				return RecheckProfile{
					ClaimID:                  "claim-99",
					Revision:                 4,
					ExpectedMethod:           "vestigium:recheck/v1",
					Expiry:                   now.Add(3 * time.Hour),
					DependencySnapshotDigest: shaA,
					ClaimDigest:              shaB,
					PreviousEvidenceDigest:   shaC,
					BindingID:                "bind-east-1",
					ReminderAt:               now.Add(1 * time.Hour),
				}.ToInvitation(InvitationMeta{
					InvitationID: "inv-recheck-1",
					WorkRef:      "vestigium:claim/claim-99",
					Summary:      "Recheck stale claim 99 against pinned dependency snapshot",
				})
			},
			check: func(t *testing.T, dp *DecodedProfile) {
				if dp.Recheck == nil || dp.Recheck.ClaimID != "claim-99" || dp.Recheck.Revision != 4 || dp.Recheck.DependencySnapshotDigest != shaA {
					t.Fatalf("unexpected decoded recheck: %+v", dp.Recheck)
				}
			},
		},
		{
			name: ProfilePeerCard,
			build: func() (Invitation, error) {
				return PeerCardProfile{
					ExpectedPeer:     strings.Repeat("ab", 64),
					ExpectedOperator: "op-west",
					CardDigest:       shaA,
					CardSize:         4096,
					BundleSchema:     "nectere-compute/peer-card/v1",
					IntentOnly:       true,
					Deadline:         now.Add(time.Hour),
				}.ToInvitation(InvitationMeta{
					InvitationID: "inv-peercard-1",
					WorkRef:      "nectere:onboarding/card-1",
					Summary:      "Review public peer card digest and confirm pairing intent",
				})
			},
			check: func(t *testing.T, dp *DecodedProfile) {
				if dp.PeerCard == nil || dp.PeerCard.CardSize != 4096 || !dp.PeerCard.IntentOnly || dp.PeerCard.CardDigest != shaA {
					t.Fatalf("unexpected decoded peer-card: %+v", dp.PeerCard)
				}
			},
		},
		{
			name: ProfileCompute + "/rev2",
			build: func() (Invitation, error) {
				return ComputeProfile{
					ProposalDigest:         shaB,
					Revision:               2,
					PreviousProposalDigest: shaA,
					ComputeProfile:         "gpu-small-v1",
					ResourceCeiling:        "cpu=4,mem_gib=16",
					CostCeiling:            "credits=50",
					ValidFrom:              now,
					ValidUntil:             now.Add(5 * time.Hour),
					MaxDuration:            30 * time.Minute,
					WorkspaceScope:         "work/out",
					PermittedOutputs:       "digest-only",
					AttachmentFileDigest:   shaC,
				}.ToInvitation(InvitationMeta{
					InvitationID: "inv-compute-2",
					WorkRef:      "compute:proposal/prop-2",
					Summary:      "Propose revision 2 bounded compute terms for pre-offer review",
				})
			},
			check: func(t *testing.T, dp *DecodedProfile) {
				if dp.Compute == nil || dp.Compute.Revision != 2 || dp.Compute.PreviousProposalDigest != shaA || dp.Compute.AttachmentFileDigest != shaC || dp.Compute.MaxDuration != 30*time.Minute {
					t.Fatalf("unexpected decoded compute: %+v", dp.Compute)
				}
			},
		},
		{
			name: ProfileResponse,
			build: func() (Invitation, error) {
				return ResponseProfile{
					OriginalEnvelopeDigest: shaA,
					OriginalInvitationID:   "inv-compute-2",
					Revision:               2,
					Decision:               "provisional_agree",
					OriginalProfile:        ProfileCompute,
					PreviousProposalDigest: shaB,
					EvidenceDigest:         shaC,
					Expiry:                 now.Add(4 * time.Hour),
				}.ToInvitation(InvitationMeta{
					InvitationID: "inv-resp-1",
					WorkRef:      "compute:response/prop-2",
					Summary:      "Provisional agreement on compute proposal revision 2",
				})
			},
			check: func(t *testing.T, dp *DecodedProfile) {
				if dp.Response == nil || dp.Response.Decision != "provisional_agree" || dp.Response.OriginalProfile != ProfileCompute || dp.Response.EvidenceDigest != shaC {
					t.Fatalf("unexpected decoded response: %+v", dp.Response)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv, err := tc.build()
			if err != nil {
				t.Fatalf("build profile invitation: %v", err)
			}
			raw, err := MarshalInvitation(inv)
			if err != nil {
				t.Fatalf("MarshalInvitation: %v", err)
			}
			unmarshaled, err := UnmarshalInvitation(raw)
			if err != nil {
				t.Fatalf("UnmarshalInvitation: %v", err)
			}
			env, err := Seal(alice, bob.Public, unmarshaled, SealOptions{Now: now, TTL: 8 * time.Hour})
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			if err := Verify(env, bob.Public, alice.Public, OpenOptions{Now: now.Add(time.Minute)}); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			opened, err := Open(env, bob, alice.Public, OpenOptions{Now: now.Add(time.Minute)})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			dp, err := DecodeProfile(opened.Invitation)
			if err != nil {
				t.Fatalf("DecodeProfile: %v", err)
			}
			tc.check(t, dp)
		})
	}
}

func TestWorkflowProfilesRejectInvalidRoutingAndKeepUnprofiledReadable(t *testing.T) {
	alice, _ := GenerateIdentity("alice")
	bob, _ := GenerateIdentity("bob")
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	shaA := "sha256:" + strings.Repeat("a", 64)

	// 1. Unprofiled v1 invitation remains readable via Open, but rejected for profile routing.
	legacyInv := Invitation{
		Schema:       InvitationSchema,
		InvitationID: "inv-legacy-1",
		WorkRef:      "nexum:task/legacy-review",
		Action:       "review",
		Summary:      "Legacy unprofiled invitation remains manually readable",
		Constraints:  map[string]string{"mode": "manual"},
	}
	env, err := Seal(alice, bob.Public, legacyInv, SealOptions{Now: now, TTL: time.Hour})
	if err != nil {
		t.Fatalf("Seal legacy unprofiled: %v", err)
	}
	opened, err := Open(env, bob, alice.Public, OpenOptions{Now: now})
	if err != nil {
		t.Fatalf("Open legacy unprofiled: %v", err)
	}
	if err := ValidateProfile(opened.Invitation); !errors.Is(err, ErrUnknownProfile) || !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("ValidateProfile unprofiled err = %v, want ErrUnknownProfile & ErrInvalidProfile", err)
	}

	// 2. Unknown profile version rejected for routing (even if readable as raw v1 JSON).
	unknownProf := legacyInv
	unknownProf.Constraints = map[string]string{"profile": "contact.v99"}
	if _, err := DecodeProfile(unknownProf); !errors.Is(err, ErrUnknownProfile) {
		t.Fatalf("DecodeProfile unknown version err = %v, want ErrUnknownProfile", err)
	}

	// 3. Mismatched action rejected.
	contactInv, err := ContactProfile{
		Contact: "bob",
		Purpose: "Discuss speculum run",
	}.ToInvitation(InvitationMeta{
		InvitationID: "inv-c1",
		WorkRef:      "posta:contact/bob",
		Summary:      "Contact bob",
	})
	if err != nil {
		t.Fatalf("ContactProfile.ToInvitation: %v", err)
	}
	wrongAction := cloneInvitation(contactInv)
	wrongAction.Action = "implement"
	if err := ValidateProfile(wrongAction); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("wrong action err = %v, want ErrInvalidProfile", err)
	}

	// 4. Forbidden & cross-profile keys rejected.
	for _, badKey := range []string{"raw_rows", "csv", "private_key", "auto_dial", "claim_id", "decision", "unknown_extra"} {
		mut := cloneInvitation(contactInv)
		mut.Constraints[badKey] = "bad"
		if err := ValidateProfile(mut); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("forbidden/unsupported constraint key %q err = %v, want ErrInvalidProfile", badKey, err)
		}
	}
	for _, badDig := range []string{"raw_rows", "private_key", "source"} {
		mut := cloneInvitation(contactInv)
		mut.ArtifactDigests = map[string]string{badDig: shaA}
		if err := ValidateProfile(mut); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("forbidden/unsupported digest key %q err = %v, want ErrInvalidProfile", badDig, err)
		}
	}

	// 5. Missing required constraint / digest rejected.
	missingPurpose := cloneInvitation(contactInv)
	delete(missingPurpose.Constraints, "purpose")
	if err := ValidateProfile(missingPurpose); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("missing required key err = %v, want ErrInvalidProfile", err)
	}

	reproNoRecipe := Invitation{
		Schema:          InvitationSchema,
		InvitationID:    "inv-repro-bad",
		WorkRef:         "speculum:job/1",
		Action:          "verify",
		Summary:         "Missing recipe digest",
		ArtifactDigests: map[string]string{"source": shaA},
		Constraints:     map[string]string{"profile": ProfileReproduce, "policy_ref": "speculum:pol/1"},
	}
	if err := ValidateProfile(reproNoRecipe); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("missing required digest err = %v, want ErrInvalidProfile", err)
	}

	// 6. Transcript and size/summary bounds enforced.
	transcriptProf := cloneInvitation(contactInv)
	transcriptProf.Constraints["chat_history"] = "hi"
	if err := ValidateProfile(transcriptProf); !errors.Is(err, ErrTranscriptDisallowed) {
		t.Fatalf("transcript key err = %v, want ErrTranscriptDisallowed", err)
	}

	oversizedSummary := cloneInvitation(contactInv)
	oversizedSummary.Summary = strings.Repeat("x", MaxSummaryRunes+1)
	if err := ValidateProfile(oversizedSummary); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("oversized summary err = %v, want ErrInvalidInvitation", err)
	}

	oversizedPayload := cloneInvitation(contactInv)
	oversizedPayload.Scope = make([]string, 0, MaxScopeEntries)
	// Exceed 16 KiB within 32 scope items using 256-char items? 32*256 = 8192; add constraints/digests too?
	// Check MaxInvitationBytes enforcement directly when >16 KiB (e.g. multi-byte UTF-8 runes: 256 3-byte runes = 768 bytes each * 24 = 18432 bytes > 16 KiB!).
	rune256 := strings.Repeat("あ", 256)
	for i := 0; i < 24; i++ {
		oversizedPayload.Scope = append(oversizedPayload.Scope, rune256)
	}
	if err := ValidateProfile(oversizedPayload); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("oversized profile payload err = %v, want ErrInvalidInvitation", err)
	}

	// 7. Disallowed WorkRef values (URLs, paths, shell flags/metacharacters).
	for _, badRef := range []string{
		"https://example.com/recipe",
		"file:///etc/passwd",
		"ssh://host/path",
		"/var/tmp/job",
		"../escape",
		"~/local",
		"-rf",
		"nexum:task/1;rm",
		"nexum:task/1|cat",
	} {
		mut := cloneInvitation(contactInv)
		mut.WorkRef = badRef
		if err := ValidateProfile(mut); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("WorkRef %q err = %v, want ErrInvalidProfile", badRef, err)
		}
	}

	// 8. Contradictory profile fields.
	badCases := []struct {
		name string
		fn   func() (Invitation, error)
	}{
		{
			name: "contact bad reply_scope",
			fn: func() (Invitation, error) {
				return ContactProfile{Contact: "bob", Purpose: "chat", ReplyScope: "auto_call"}.
					ToInvitation(InvitationMeta{WorkRef: "posta:contact/bob", Summary: "bad"})
			},
		},
		{
			name: "study raw_rows disclosure",
			fn: func() (Invitation, error) {
				return StudyProfile{
					StudyID: "s1", AggregationPolicy: "concordia:p1", Round: 1,
					StudyDefinitionDigest: shaA, AggregationPolicyDigest: shaA, DisclosureMode: "raw_rows",
				}.ToInvitation(InvitationMeta{WorkRef: "concordia:s1", Summary: "bad"})
			},
		},
		{
			name: "recheck reminder after expiry",
			fn: func() (Invitation, error) {
				return RecheckProfile{
					ClaimID: "c1", Revision: 1, ExpectedMethod: "speculum",
					Expiry: now.Add(time.Hour), ReminderAt: now.Add(2 * time.Hour),
					DependencySnapshotDigest: shaA,
				}.ToInvitation(InvitationMeta{WorkRef: "vestigium:c1", Summary: "bad"})
			},
		},
		{
			name: "peer-card oversized card_size",
			fn: func() (Invitation, error) {
				return PeerCardProfile{
					ExpectedPeer: "peer1", ExpectedOperator: "op1",
					CardDigest: shaA, CardSize: maxPeerCardBytes + 1,
				}.ToInvitation(InvitationMeta{WorkRef: "nectere:card/1", Summary: "bad"})
			},
		},
		{
			name: "compute rev1 with previous_proposal_digest",
			fn: func() (Invitation, error) {
				return ComputeProfile{
					ProposalDigest: shaA, Revision: 1, PreviousProposalDigest: shaA,
					ComputeProfile: "small", ResourceCeiling: "cpu=1", CostCeiling: "0",
					ValidFrom: now, ValidUntil: now.Add(time.Hour),
				}.ToInvitation(InvitationMeta{WorkRef: "compute:p/1", Summary: "bad"})
			},
		},
		{
			name: "compute rev2 missing previous_proposal_digest",
			fn: func() (Invitation, error) {
				return ComputeProfile{
					ProposalDigest: shaA, Revision: 2,
					ComputeProfile: "small", ResourceCeiling: "cpu=1", CostCeiling: "0",
					ValidFrom: now, ValidUntil: now.Add(time.Hour),
				}.ToInvitation(InvitationMeta{WorkRef: "compute:p/2", Summary: "bad"})
			},
		},
		{
			name: "compute rev2 self-referencing previous_proposal_digest",
			fn: func() (Invitation, error) {
				return ComputeProfile{
					ProposalDigest: shaA, Revision: 2, PreviousProposalDigest: shaA,
					ComputeProfile: "small", ResourceCeiling: "cpu=1", CostCeiling: "0",
					ValidFrom: now, ValidUntil: now.Add(time.Hour),
				}.ToInvitation(InvitationMeta{WorkRef: "compute:p/2", Summary: "bad"})
			},
		},
		{
			name: "compute invalid window",
			fn: func() (Invitation, error) {
				return ComputeProfile{
					ProposalDigest: shaA, Revision: 1,
					ComputeProfile: "small", ResourceCeiling: "cpu=1", CostCeiling: "0",
					ValidFrom: now, ValidUntil: now,
				}.ToInvitation(InvitationMeta{WorkRef: "compute:p/1", Summary: "bad"})
			},
		},
		{
			name: "response to response disallowed",
			fn: func() (Invitation, error) {
				return ResponseProfile{
					OriginalEnvelopeDigest: shaA, OriginalInvitationID: "inv-prev",
					Revision: 1, Decision: "accept", OriginalProfile: ProfileResponse,
				}.ToInvitation(InvitationMeta{WorkRef: "posta:reply/1", Summary: "bad"})
			},
		},
		{
			name: "response invalid decision",
			fn: func() (Invitation, error) {
				return ResponseProfile{
					OriginalEnvelopeDigest: shaA, OriginalInvitationID: "inv-prev",
					Revision: 1, Decision: "execute_now",
				}.ToInvitation(InvitationMeta{WorkRef: "posta:reply/1", Summary: "bad"})
			},
		},
		{
			name: "response same invitation id",
			fn: func() (Invitation, error) {
				return ResponseProfile{
					OriginalEnvelopeDigest: shaA, OriginalInvitationID: "inv-same",
					Revision: 1, Decision: "accept",
				}.ToInvitation(InvitationMeta{InvitationID: "inv-same", WorkRef: "posta:reply/1", Summary: "bad"})
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.fn(); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("%s err = %v, want ErrInvalidProfile", tc.name, err)
			}
		})
	}
}

func TestEffectiveExpiryAndReplyAuthorization(t *testing.T) {
	alice, _ := GenerateIdentity("alice")
	bob, _ := GenerateIdentity("bob")
	carol, _ := GenerateIdentity("carol")
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	shaA := "sha256:" + strings.Repeat("a", 64)

	origInv, err := RecheckProfile{
		ClaimID:                  "claim-7",
		Revision:                 1,
		ExpectedMethod:           "speculum",
		Expiry:                   now.Add(2 * time.Hour),
		DependencySnapshotDigest: shaA,
	}.ToInvitation(InvitationMeta{
		InvitationID: "inv-orig-7",
		WorkRef:      "vestigium:claim/7",
		Summary:      "Recheck claim 7",
	})
	if err != nil {
		t.Fatalf("RecheckProfile: %v", err)
	}
	origEnv, err := Seal(alice, bob.Public, origInv, SealOptions{Now: now, TTL: 4 * time.Hour})
	if err != nil {
		t.Fatalf("Seal orig: %v", err)
	}
	origDigest, err := origEnv.Digest()
	if err != nil {
		t.Fatalf("origEnv.Digest: %v", err)
	}

	// EffectiveExpiry takes earliest across envelope expiry, profile expiry, and task deadline.
	eff, err := EffectiveExpiry(now.Add(4*time.Hour), origInv, now.Add(90*time.Minute))
	if err != nil {
		t.Fatalf("EffectiveExpiry: %v", err)
	}
	if !eff.Equal(now.Add(90 * time.Minute)) {
		t.Fatalf("EffectiveExpiry = %v, want %v", eff, now.Add(90*time.Minute))
	}

	// Valid reply from Bob within original expiry succeeds.
	replyInv, err := ResponseProfile{
		OriginalEnvelopeDigest: origDigest,
		OriginalInvitationID:   origInv.InvitationID,
		Revision:               1,
		Decision:               "verified",
		OriginalProfile:        ProfileRecheck,
		EvidenceDigest:         shaA,
		Expiry:                 now.Add(2 * time.Hour),
	}.ToInvitation(InvitationMeta{
		InvitationID: "inv-reply-7",
		WorkRef:      "vestigium:reply/7",
		Summary:      "Verified claim 7 snapshot",
	})
	if err != nil {
		t.Fatalf("ResponseProfile: %v", err)
	}
	replyEnv, err := Seal(bob, alice.Public, replyInv, SealOptions{Now: now.Add(time.Minute), ExpiresAt: now.Add(4 * time.Hour)})
	if err != nil {
		t.Fatalf("Seal reply: %v", err)
	}
	if err := ValidateReplyForEnvelope(origEnv, origInv, replyEnv, replyInv); err != nil {
		t.Fatalf("ValidateReplyForEnvelope valid reply: %v", err)
	}

	// Carol (not addressed recipient) cannot reply.
	carolReply, err := Seal(carol, alice.Public, replyInv, SealOptions{Now: now.Add(time.Minute), ExpiresAt: now.Add(3 * time.Hour)})
	if err != nil {
		t.Fatalf("Seal carolReply: %v", err)
	}
	if err := ValidateReplyForEnvelope(origEnv, origInv, carolReply, replyInv); !errors.Is(err, ErrSenderMismatch) {
		t.Fatalf("carol reply err = %v, want ErrSenderMismatch", err)
	}

	// Reply cannot extend expiry beyond originalEnv.ExpiresAt.
	extendedReply, err := Seal(bob, alice.Public, replyInv, SealOptions{Now: now.Add(time.Minute), ExpiresAt: now.Add(5 * time.Hour)})
	if err != nil {
		t.Fatalf("Seal extendedReply: %v", err)
	}
	if err := ValidateReplyForEnvelope(origEnv, origInv, extendedReply, replyInv); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("extended reply err = %v, want ErrInvalidProfile", err)
	}

	// No automatic response to responses.
	replyToReplyInv, err := ResponseProfile{
		OriginalEnvelopeDigest: origDigest,
		OriginalInvitationID:   replyInv.InvitationID,
		Revision:               1,
		Decision:               "accept",
	}.ToInvitation(InvitationMeta{
		InvitationID: "inv-reply-loop",
		WorkRef:      "posta:reply/loop",
		Summary:      "Disallowed response to response",
	})
	if err != nil {
		t.Fatalf("ResponseProfile loop: %v", err)
	}
	loopEnv, err := Seal(alice, bob.Public, replyToReplyInv, SealOptions{Now: now.Add(2 * time.Minute), ExpiresAt: now.Add(3 * time.Hour)})
	if err != nil {
		t.Fatalf("Seal loopEnv: %v", err)
	}
	if err := ValidateReplyForEnvelope(replyEnv, replyInv, loopEnv, replyToReplyInv); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("response-to-response err = %v, want ErrInvalidProfile", err)
	}
}

func TestSupportedProfilesAndRulesInspection(t *testing.T) {
	got := SupportedProfiles()
	want := []string{
		ProfileCompute,
		ProfileContact,
		ProfilePeerCard,
		ProfileRecheck,
		ProfileReproduce,
		ProfileResponse,
		ProfileStudy,
	}
	if len(got) != len(want) {
		t.Fatalf("SupportedProfiles len = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("SupportedProfiles[%d] = %q, want %q", i, got[i], want[i])
		}
		if _, ok := ProfileAction(got[i]); !ok {
			t.Fatalf("ProfileAction(%q) missing", got[i])
		}
		rule, ok := LookupProfileRule(got[i])
		if !ok || len(rule.RequiredConstraints) == 0 || len(rule.ForbiddenKeys) == 0 {
			t.Fatalf("LookupProfileRule(%q) invalid: ok=%v rule=%+v", got[i], ok, rule)
		}
		// Defensive copy check.
		rule.RequiredConstraints[0] = "mutated"
		rule2, _ := LookupProfileRule(got[i])
		if rule2.RequiredConstraints[0] == "mutated" {
			t.Fatalf("LookupProfileRule did not return defensive copy")
		}
	}
	if _, ok := ProfileAction("unknown.v1"); ok {
		t.Fatalf("expected false for unknown profile")
	}
}
