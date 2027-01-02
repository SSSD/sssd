/*
 * Copyright (C) 2026 Red Hat
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#ifndef SSS_BOT_PROTOCOL_H_
#define SSS_BOT_PROTOCOL_H_

/*
 * SSS_PAM_BOT_REGISTER body (local IPC, native uint32_t fields):
 * [version][BOT short name including NUL][claims length][claims NDR bytes].
 * The producer verifies the PAC; only privileged local clients may register.
 */
#define SSS_BOT_REGISTER_VERSION 1
#define SSS_BOT_CLAIMS_MAX_SIZE (1024 * 1024)
/* Reserve room for the packet header, name and framing above the NDR limit. */
#define SSS_BOT_REGISTER_MAX_PACKET_SIZE (SSS_BOT_CLAIMS_MAX_SIZE + 1024)

#endif /* SSS_BOT_PROTOCOL_H_ */
