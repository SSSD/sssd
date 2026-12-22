/*
    Authors:
        Akshay Sakure <asakure@redhat.com>

    Kerberos keytab validation utilities

    Copyright (C) 2026 Red Hat

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include <popt.h>
#include <stdio.h>
#include <unistd.h>
#include <talloc.h>

#include "util/util.h"
#include "tools/common/sss_tools.h"
#include "tools/sssctl/sssctl.h"

errno_t sssctl_validate_keytab(struct sss_cmdline *cmdline,
                               struct sss_tool_ctx *tool_ctx)
{
    TALLOC_CTX *tmp_ctx;
    const char *keytab = NULL;
    const char *principal = NULL;
    bool kinit_succeeded = false;
    errno_t ret;

    struct poptOption options[] = {
        { "keytab", 'k', POPT_ARG_STRING, &keytab, 0,
          _("Path to Kerberos keytab file (default: system default keytab)"),
          NULL },
        { "principal", 'p', POPT_ARG_STRING, &principal, 0,
          _("Kerberos principal to validate (AD/Samba: HOSTNAME$, IPA/MIT: host/name@REALM)"),
          NULL },
        POPT_TABLEEND
    };

    ret = sss_tool_popt(cmdline, options, SSS_TOOL_OPT_OPTIONAL, NULL, NULL);
    if (ret != EOK) {
        DEBUG(SSSDBG_CRIT_FAILURE, "Unable to parse command arguments\n");
        return ret;
    }

    tmp_ctx = talloc_new(NULL);
    if (tmp_ctx == NULL) {
        return ENOMEM;
    }

    if (principal == NULL) {
        ERROR("No principal specified. Use --principal (-p) to provide the host principal.\n"
              "Examples:\n"
              "  AD:    HOSTNAME$\n"
              "  IPA:   host/hostname.example.com@REALM\n");
        ret = EINVAL;
        goto done;
    }

    PRINT("Validating Kerberos keytab for principal: %s\n\n", principal);

    /*
     * Step 1: verify the host principal can obtain a TGT using the keytab.
     * Confirms the keytab is readable and the principal exists on the KDC.
     */
    PRINT("Verifying kerberos principal with kinit -k ...\n");
    if (keytab != NULL) {
        ret = sssctl_run_command(
            (const char *[]){"kinit", "-k", "-t", keytab, principal, NULL});
    } else {
        ret = sssctl_run_command(
            (const char *[]){"kinit", "-k", principal, NULL});
    }

    if (ret != EOK) {
        goto done;
    }
    PRINT("kinit succeeded\n\n");
    kinit_succeeded = true;

    /*
     * Step 2: verify the KVNO in the keytab matches the KDC.
     * kvno uses the TGT from step 1 to request a service ticket.
     * A mismatch means the keytab is stale and needs to be re-keyed.
     */
    PRINT("Verifying Key Version Number consistency with kvno ...\n");
    ret = sssctl_run_command((const char *[]){"kvno", principal, NULL});
    if (ret != EOK) {
        goto done;
    }
    PRINT("kvno succeeded; KVNO in keytab matches with KDC\n\n");

    PRINT("Keytab validation successful.\n");
    ret = EOK;

done:
    if (kinit_succeeded) {
        sssctl_run_command((const char *[]){"kdestroy", NULL});
    }
    talloc_free(tmp_ctx);
    return ret;
}
