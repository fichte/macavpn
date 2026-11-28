    else if (streq(p[0], "macavpn-token-file") && p[1] && !p[2])
    {
        /* macavpn: same as "auth-user-pass FILE". Tunnelblick copies the file of
         * an auth-user-pass option into the installed configuration (freezing
         * the short-lived Entra token) and cannot pass passwords longer than 251
         * bytes over the management interface; it leaves this option alone, so
         * OpenVPN reads the live token file on every (re)connect. Config only,
         * a server cannot push it. */
        VERIFY_PERMISSION(OPT_P_GENERAL);
        options->auth_user_pass_username_only = false;
        options->auth_user_pass_file = p[1];
        options->auth_user_pass_file_inline = false;
    }
