# Classical DNSSEC qualification

The ordinary MSTest suite runs on Linux and Windows without a network dependency.
The separate Linux BIND job signs fresh ECDSA P-256 zones with pinned BIND 9.21.28,
checks each zone independently, and exercises recursive and direct forwarding
resolution over DNS wire transport in a network namespace with no default route.
The isolated test process uses only its dedicated build output's root hints and
trust anchor. The normal suite excludes the BindIntegration category; the
integration job explicitly selects it and treats an empty test run as an error.
Do not run the integration test outside its harness. The fixture uses TEST-NET-1
addresses assigned to isolated loopback interfaces. Public signed zones, DS records,
readiness, runtime versions, routes and test results are retained; private keys
are excluded. The initial test covers positive and negative answers, NSEC/NSEC3,
wildcard, unsigned delegation, cache reuse and anchored forwarding.
The fixture is adapted from 3aba5544, with no ML-DSA production dependencies.
