dnl A macro to check for sd-varlink / sd-json support in libsystemd.
dnl The sd-varlink.h and sd-json.h public APIs were introduced in systemd 257,
dnl which is required to build the systemd userdb (varlink) provider.
AC_DEFUN([AM_CHECK_SD_VARLINK],
[
    PKG_CHECK_MODULES([SYSTEMD_VARLINK], [libsystemd >= 257],
        [AC_DEFINE_UNQUOTED([HAVE_SD_VARLINK], 1,
                            [Build with sd-varlink support])],
        [AC_MSG_ERROR([libsystemd >= 257 (with sd-varlink) is required for dnl
--with-userdb-varlink])])

    SAVE_CFLAGS="$CFLAGS"
    CFLAGS="$CFLAGS $SYSTEMD_VARLINK_CFLAGS"
    AC_CHECK_HEADERS([systemd/sd-varlink.h systemd/sd-json.h], [],
        [AC_MSG_ERROR([systemd/sd-varlink.h and systemd/sd-json.h are required dnl
for --with-userdb-varlink])])
    CFLAGS="$SAVE_CFLAGS"
])
