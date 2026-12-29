package protocol

// CurrentVersion is the configuration capability version advertised by the agent.
const CurrentVersion int32 = SourceIPVersion
const SourceIPVersion int32 = 43
const IPv6SlotsVersion int32 = 42
const IPv6RecoveryVersion int32 = 41
const MultiDDNSVersion int32 = 40

const IncrementalUsageVersion int32 = 39
const MaxTrafficDeltas = 4096
const RuleDiagnosticVersion int32 = 38

const IPRecoveryProfileVersion int32 = 36

// EncryptedTunnelVersion adds durable handshake replay protection, the DTLS
// metadata envelope, and continuous Mux padding. Both endpoints must support it.
const EncryptedTunnelVersion int32 = 35

const MuxVersion int32 = 34

const ClientTCPBrutalVersion int32 = 33

const BrutalVersion int32 = 32

const DDNSInterfaceVersion int32 = 30
