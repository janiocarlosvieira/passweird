# Architecture Decision Records

Record of Passweird's architecture decisions. Each ADR describes a context, the decision made
and its consequences. ADRs are not edited after being accepted — a decision that changes is
superseded by a new ADR.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-geracao-rsa-deterministica.md) | Deterministic RSA key generation | Accepted |
| [0002](0002-amostragem-de-primos-rejeicao-vs-incremental.md) | Prime sampling: rejection, not incremental search | Accepted |
| [0003](0003-chave-publica-publicada-como-oraculo-offline.md) | Published public key as an offline oracle | Accepted (risk accepted) |
| [0004](0004-separacao-de-dominio-no-info-do-hkdf.md) | Domain separation in the HKDF `info` string | Accepted |
| [0005](0005-processamento-em-lote-de-chaveiros.md) | Batch processing of keyring files | Proposed |
| [0006](0006-formato-do-log-e-deteccao-por-registro.md) | Log format and per-record detection | Accepted |
| [0007](0007-verificacao-de-senha-contra-o-log.md) | Password verification against the log | Proposed |
| [0008](0008-kotlin-multiplatform-port.md) | Kotlin Multiplatform port | Proposed |
| [0009](0009-v3-key-stretching-and-derivation.md) | v3: memory-hard stretching, canonical inputs and a tiered, syncable journal | Accepted |
| [0010](0010-linux-desktop-application.md) | A Linux desktop application over the v3 core | Accepted |
| [0011](0011-android-application-for-v3.md) | The Android application for v3 (Kotlin) | Accepted |
| [0012](0012-windows-application.md) | The Windows application | Proposed |
| [0013](0013-profiles.md) | Profiles: several independent installations on one device | Accepted |
| [0014](0014-passweird-mgr-split-and-derivation-adjustments.md) | Separating passnoid and passnoid-mgr, and adjustments to the derivation | Proposed |
| [0015](0015-mgr-initial-architecture.md) | Initial architecture of mgr | Proposed (draft) |

The execution plan for the proposed ADRs is in
[`../PLANO-DE-ACAO.md`](../PLANO-DE-ACAO.md).
