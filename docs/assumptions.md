# Model assumptions and limitations

CutoverProof is a bounded research prototype. A `SAFE` or `UNSAT` result means no supported path remains under the rules below. It is not a proof about a live AWS account.

## Execution boundary

- All analysis is local. The tool never calls AWS and never applies Terraform.
- IAM configurations and scenarios are JSON files in `data/`.
- No AWS credentials, account identifiers, or customer data are required. Fixtures are synthetic.
- Files are parsed as data, never executed.
- The Z3 result is generated from the graph produced by the evaluator. It is not a cached or hardcoded verdict.

## Supported policy sources

| Source | Normalized as | Notes |
|---|---|---|
| Managed identity policy | `policy_type=identity`, `source=managed` | Attached to a modeled user or role. |
| Inline identity policy | `policy_type=identity`, `source=inline` | Attachment is the identity ARN. |
| Role trust policy | `policy_type=trust`, `source=trust` | Principal matching plus `sts:AssumeRole`. |
| S3 bucket policy | `policy_type=resource`, `source=bucket` | Same-account object access. |
| KMS key policy | `policy_type=kms_key`, `source=kms_key` | Explicit Deny wins. |
| KMS grant | Separate grant model | Treated as a direct allow for the named grantee and operation. |

## Supported statement structure

- `Effect` must be `Allow` or `Deny`.
- `Action` or `NotAction`, but not both.
- `Resource` or `NotResource`, but not both where a resource is required.
- `Sid` is preserved.
- `Principal` and `NotPrincipal` are supported for trust and resource policies. Identity policies reject Principal.
- `Action`, `Resource`, and principal matching support `*` and `?` wildcards over the supplied strings.
- Account-root principals and bare 12-digit account IDs match users and roles in that account.

## Supported conditions

Operators:

- `StringEquals`
- `StringNotEquals`
- `StringEqualsIgnoreCase`
- `StringNotEqualsIgnoreCase`
- `StringLike`
- `StringNotLike`
- `ArnEquals`
- `ArnNotEquals`
- `ArnLike`
- `ArnNotLike`
- `Bool`

Context keys:

- `aws:PrincipalArn`
- `aws:PrincipalAccount`
- `aws:ResourceAccount`
- `aws:SourceAccount`
- `aws:SourceArn`
- `aws:SecureTransport`

If a matching statement uses another operator or key, or references a key absent from the scenario context, the statement is treated as indeterminate. The evaluator does not silently treat the condition as true or false.

## Authorization semantics

1. An explicit Deny that matches the request wins over all Allows.
2. Identity policies and same-account resource policies are combined as a union, subject to explicit Deny.
3. A role assumption requires:
   - the caller's identity policy to allow `sts:AssumeRole` on the role ARN; and
   - the role trust policy to allow the caller.
4. S3 reads evaluate identity policies and the bucket policy.
5. KMS operations evaluate identity policies, the key policy, and matching grants.
   - An explicit Deny in the key policy wins.
   - Grants can otherwise allow the named grantee without a separate identity Allow. Real KMS grant creation and key-policy interaction is simplified and documented here.
6. A missing modeled principal, key, or required condition value yields `UNKNOWN`.
7. `UNKNOWN` is never converted to `ALLOW`, `SAFE`, or `UNSAT`.

## Attack-path semantics

- A path is successful only if the principal can perform every required S3 action and every required KMS action.
- Assume-role chains are followed through supported trust and identity edges.
- Cycles are prevented with per-path visited tracking.
- Path results are deterministic and capped to a bounded number of paths.
- The graph is same-account only.

## Z3 semantics

Z3 encodes reachability, not IAM pattern matching. The evaluator provides the supported edge set; the solver proves whether any reachable principal has all required capabilities.

- `SAT`: a violating path exists and a traceable counterexample is returned.
- `UNSAT`: no supported path exists in the encoded graph.
- `UNKNOWN`: the model contains an indeterminate path, the solver times out, or a trace cannot be preserved.

The solver result is never replaced by a heuristic or a hardcoded answer.

## Deployment and planning model

- A deployment is an explicit list of typed actions. The loader applies them to the before configuration and requires the effective result to match the declared after configuration.
- Propagation delay is measured in logical stages. Defaults are identity/trust `0`, bucket/KMS key/KMS grant `1`; scenarios may override them. These are model parameters, not AWS service-level guarantees.
- Existing STS sessions are credentials whose role permissions are re-evaluated against the current configuration. A session is an additional entry edge while valid; it does not preserve a policy snapshot. Session policies are not modeled.
- Failures are deterministic scenario profiles with a step and a before/after trigger. Rollback restores the pre-deployment snapshot. It is not an AWS inverse-API operation.
- The pre-cutover baseline is displayed as context but is not counted as a deployment-caused unsafe stage. The verdict counts stages produced by the sequence.
- Legitimate access is a hard constraint at every post-baseline stage and at failure/rollback stages.
- The planner is exhaustive up to six actions, then a deterministic bounded beam search. It reports measured baselines and failure exposure; it does not claim global optimality above the exhaustive limit.

## Not modeled

- Session policies.
- SCPs, permission boundaries, AWS Organizations, IAM Identity Center, or cross-account authorization.
- Conditions outside the whitelist, policy variables, `ForAnyValue`/`ForAllValues`, `Null`, or `...IfExists`.
- S3 Access Points, Object Lambda, VPC endpoint policies, bucket ACLs, or KMS encryption-context conditions.
- Terraform plan parsing or execution.
- Report deletion or retention policies.
- A CI performance regression gate.

## Reporting and evaluation model

- Reports are explicit, versioned, append-only JSON files under `data/reports`.
- A report embeds the static analysis, optional planner result, recommended transition, recommendations, assumptions, and limitations.
- The report's top-level `security_status`, `title`, `created_at`, `summary.scenarios_tested`, and `summary.attack_paths` feed the existing Overview reader.
- The Phase 7 harness compares authored, deny-first, and planned orders over a local synthetic suite.
- It models one protected-resource read per post-baseline stage. Unauthorized successful operations and exposure ticks are the number of those stages with an allowed path.
- Legitimate failures are post-baseline stages with a required capability not allowed.
- Completion is the number of post-baseline stages. Verification time is measured separately and is not used for ranking.
- Evaluation results are local and synthetic; they are not an AWS benchmark.

## Current implementation boundary

Phases 1 to 7 are implemented: local loading, evaluation, diffing, graph simulation, Z3 reachability, transition simulation, sessions, propagation, deterministic failure/rollback, safe planning, reporting, and the evaluation harness.

A `SAFE` result is a statement about the current bounded model and selected deployment sequence, not about a live AWS account. Failure exposure is reported separately and is not silently converted into a safe claim.
