# Self-service evaluation offer

Status: proposal only; founder approval and a written commercial agreement
required. No checkout or payment is activated by this document.

**Buyer:** an API or gateway operator whose downstream receiver needs to verify
an exact action and delegated authority independently of the caller's logs.
First establish whether native IAM or gateway policy already meets that need.

1. Run `npm ci`, `npm run build`, then `npm run commercial:evaluate` from the
   repository root. This uses synthetic local evidence, not customer data.
2. Run `npm run test:receiver-audit` for the Python/OpenSSL verifier and
   negative delegation cases. Supply only customer-controlled test trust.
3. Agree on one protected operation, receiver trust anchors, evidence retention,
   expected volume and the recipient's acceptance criteria. Compare the native
   control path against the same action and trust boundary.
4. Evaluate the reference API using its OpenAPI envelope contract. The endpoint
   verifies historical evidence; it does not authorize execution or establish an
   external effect. The reference needs PostgreSQL and tenant provisioning.
5. Proceed only if the receiver accepts the evidence and measured integration
   effort and operating costs justify a paid agreement.

Commercial scope is a time-limited, standardized evaluation of hosted verification
or a separately licensed commercial service, not bespoke consulting. Price,
volume, duration, support, retention and cancellation must be agreed before
any commitment; no price or SLA is promised here. Open-source local verification
remains available under its existing license.

Record measured setup time, successful and rejected cases, duplicate behavior,
cost per verification, support time, buyer feedback and explicit purchase
intent separately. Stop if the native alternative suffices or no buyer accepts
the evidence contract. No external outreach has been sent.
