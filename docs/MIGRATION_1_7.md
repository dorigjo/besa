# 1.6 to 1.7 release candidate

1.7 adds optional receiver-side classification binding and admission lifetime
limits. Existing callers need not enable either setting. The package remains
ESM and requires Node 20 or newer. This candidate is not published.

## Receiver rollout

1. Upgrade the receiver and run the existing signed-artifact conformance tests.
2. To enforce classification, configure the receiver's classification policy
   and bind its hash and policy ID in the signed request context as specified
   in [Runtime admission](RUNTIME_ADMISSION.md). Senders without that binding
   will be denied. Do not enable it until senders can produce the binding.
3. If configuring `maxAdmissionTtlMs`, choose a positive safe integer in
   milliseconds. Requests whose action expiry exceeds the limit relative to
   request creation are denied. Coordinate sender lifetimes before enabling it.
4. Verify allowed and denied requests at the protected callback boundary and
   retain receiver-owned trust and replay state. Historical verification is
   not authorization to execute now.

## Compatibility boundaries

V1 signed artifact formats and signature domains are unchanged. Enabling new
receiver policy intentionally changes admission decisions; roll back policy
configuration only through the receiver's authorized change process. Existing
commercial-verifier examples pinned to the published SDK remain on 1.6.0 until
the new version is explicitly published and qualified. Never install an
unpublished version from npm as if it were available.

Trust verification now rejects signatures dated before the receiver's trust
anchor enrollment. Previously accepted historical artifacts may therefore be
rejected. Enroll the issuer through the receiver's authorized process before
signing new artifacts; do not backdate enrollment to make old signatures pass.
For historical evidence, use independently established historical trust records
and an explicitly reviewed verification process. This tightening can affect
existing consumers even though the wire format is unchanged.

For candidate testing, build and pack locally (`npm ci`, `npm run build`,
`npm run test:package`, `npm run verify:package-surface`). Publication and
launch remain founder-authorized actions only.
