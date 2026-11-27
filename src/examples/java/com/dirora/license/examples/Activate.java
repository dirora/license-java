package com.dirora.license.examples;

import com.dirora.license.LicenseApiException;
import com.dirora.license.LicenseClient;
import com.dirora.license.LicenseState;
import com.dirora.license.SignIn;
import java.nio.file.Path;
import java.time.Instant;

/**
 * Activate a licence (key, sign-in or trial) and check it, the way an app does on start-up.
 * Args: tenant publicKeyHex [LICENCE-KEY | --signin productId | --trial productId]
 */
public final class Activate {
    public static void main(String[] args) throws Exception {
        LicenseClient client = LicenseClient.builder(args[0], args[1])
                .productId(args.length > 3 ? args[3] : null)
                .appVersion("1.0.0")
                .buildDate(Instant.parse("2026-11-01T00:00:00Z"))
                .cachePath(Path.of(System.getProperty("user.home"), ".example-app", "licence.json"))
                .build();
        try {
            if (args.length > 2 && args[2].equals("--signin")) {
                SignIn s = client.startSignIn();
                System.out.println("Open " + s.verificationUrl() + " and approve code " + s.userCode());
                client.waitForSignIn(s);
            } else if (args.length > 2 && args[2].equals("--trial")) {
                client.startTrial("");
            } else if (args.length > 2) {
                client.activate(args[2]);
            }
        } catch (LicenseApiException e) {
            System.err.println("failed: " + e.code());
            System.exit(1);
        }
        LicenseState state = client.check();
        if (!state.canRun()) {
            System.err.println("licence not valid for this build");
            System.exit(1);
        }
        System.out.println("licensed (" + state.token().status + ", " + state.token().licenseModel + ", online=" + state.online() + ")");
        if ("floating".equals(state.token().licenseModel)) client.release(); // free the seat on exit
    }
}
