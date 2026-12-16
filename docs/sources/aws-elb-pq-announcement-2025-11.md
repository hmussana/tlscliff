# AWS Application and Network Load Balancers Now Support Post-Quantum Key Exchange for TLS

- **Source URL:** https://aws.amazon.com/about-aws/whats-new/2025/11/network-load-balancers-post-quantum-key-exchange-tls/
- **Publisher:** AWS
- **Date:** 2025-11-21
- **Retrieved:** 2026-12-10
- **Status:** primary (announcement)

## Excerpt

ALB and NLB launched hybrid post-quantum key agreement (ML-KEM) as an opt-in TLS security policy feature (November 2025). Available in commercial, GovCloud, and China regions.

## Defaults (follow-up from current ALB/NLB SSL policy docs)

Hybrid PQ needs a PQ security policy on the listener. The console now defaults new HTTPS/TLS listeners to `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`; the CLI, CloudFormation, and CDK still default to `ELBSecurityPolicy-2016-08`. See [`aws-alb-ssl-policies.md`](aws-alb-ssl-policies.md).

## Use in tlscliff

Corroborates ALB SSL policy docs for rule `elb-pq-security-policy` (covers `elbv2` listeners including NLB).
