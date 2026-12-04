import LPCovercrypt

-- Print transitive axiom dependencies of the public proof interfaces.
#print axioms LPCovercrypt.Domain.dnf_correct
#print axioms LPCovercrypt.Domain.greatest_upper
#print axioms LPCovercrypt.Domain.rejection_correct
#print axioms LPCovercrypt.Domain.normalize_key
#print axioms LPCovercrypt.Domain.normalize_requirement
#print axioms LPCovercrypt.minimal_below
#print axioms LPCovercrypt.Domain.key_adequacy
#print axioms LPCovercrypt.Domain.ciphertext_adequacy
#print axioms LPCovercrypt.Domain.authorization_correct
#print axioms LPCovercrypt.Domain.key_downward
#print axioms LPCovercrypt.Domain.ciphertext_subsumption
#print axioms LPCovercrypt.Domain.default_minimal_subset
#print axioms LPCovercrypt.Domain.explicit_completion
#print axioms LPCovercrypt.Domain.no_cross_dimension
#print axioms LPCovercrypt.Domain.broadcast_key
#print axioms LPCovercrypt.Domain.broadcast_ciphertext
#print axioms LPCovercrypt.Domain.broadcast_reaches_current_keys
#print axioms LPCovercrypt.Domain.broadcast_only_isolation
#print axioms LPCovercrypt.Domain.mixed_broadcast_key
#print axioms LPCovercrypt.Domain.mixed_broadcast_ciphertext
#print axioms LPCovercrypt.Domain.encoding_preserves_intersection
#print axioms LPCovercrypt.Migration.compiled_target
#print axioms LPCovercrypt.Migration.invariant_step
#print axioms LPCovercrypt.Migration.reachable_invariant
#print axioms LPCovercrypt.Migration.active_target
#print axioms LPCovercrypt.Migration.active_plaintext
#print axioms LPCovercrypt.Migration.no_cross_domain
#print axioms LPCovercrypt.Migration.no_legacy_fallback
#print axioms LPCovercrypt.Migration.strict_closes_legacy
#print axioms LPCovercrypt.Migration.compatibility_retains_legacy
#print axioms LPCovercrypt.Migration.no_added_service_authority
#print axioms LPCovercrypt.Migration.invalid_plan_never_active
#print axioms LPCovercrypt.Migration.unreissued_denied
#print axioms LPCovercrypt.Migration.approved_activation_reachable
#print axioms LPCovercrypt.Migration.retained_copies_unchanged
