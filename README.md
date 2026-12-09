# SSL Certificate Inventory: SailPoint IdentityIQ plugin

Lists the SSL certificates configured for IdentityIQ (JVM cacerts, the Tomcat keystore, any other keystore you add), keeps the **app team email** for each certificate, and sends expiry reminders: manually from the page, and **automatically every day** once a certificate is within 30 days of expiry.

## What is stored where

| What | IIQ object | Notes |
|---|---|---|
| cacerts location, password, type; reminder days; CC; allowed domains; on/off switch | **Plugin Settings** | Global Settings > Plugins > SSL Certificate Inventory > Settings |
| Extra keystores (optional) | Custom `SSLCertificateInventory Config` | Import `docs/Custom-SSLCertificateInventoryConfig.optional.xml` |
| App team emails, reminder history, ignore flags | Custom `SSLCertificateContacts` | Created on the first save. Keyed by the certificate's SHA-256 fingerprint, so a renewed certificate (new fingerprint) starts with no contact. |
| Automatic email text | EmailTemplate `SSL Certificate Expiry Reminder` | Velocity variables: `$cn $issuedBy $alias $keystore $serial $sha256 $validFrom $expiresOn $daysLeft $daysAgo $expired $sans` |
| Daily job | TaskDefinition `SSL Certificate Expiry Reminder` | Schedule it to run once a day (see below) |
| Access | SPRight `SSLCertInventoryRight`, Capability `SSLCertInventoryAdministrator` | System administrators have access already |
| Audit trail | AuditEvent actions `SSLCertReminder`, `SSLCertContactUpdate` | Shown in Advanced Analytics > Audit |

## Build

1. Set `iiq.home` in `build.properties` to an exploded IdentityIQ web app (the folder that contains `WEB-INF/lib/identityiq.jar`).
2. Run `ant`. The output is `dist/SSLCertificateInventory.1.1.0.zip`.

For **IIQ 9.x (Jakarta)**:
- change the `javax.ws.rs` imports in `SSLCertResource.java` to `jakarta.ws.rs`
- change the `xmlns:ui` / `xmlns:h` namespaces in `ui/page.xhtml` as noted in that file

## Install

1. Go to **Global Settings > Plugins > New**, then upload the zip.
2. Open **Global Settings > Plugins > SSL Certificate Inventory > Settings** and set:
   - **cacerts location**: defaults to `${java.home}/lib/security/cacerts`. On a Java 8 JDK use `${java.home}/jre/lib/security/cacerts`.
   - **cacerts password**: plain text or an IIQ-encrypted value (`1:ACP:...`).
   - **cacerts type**, **reminder window (days)**, **keep reminding after expiry**, **automatic reminders enabled**, **CC on every reminder**, **allowed app team email domains**.
   - To scan more keystores (for example the Tomcat HTTPS keystore), import `docs/Custom-SSLCertificateInventoryConfig.optional.xml` after editing it.
3. Make sure **Global Settings > IdentityIQ Configuration > Mail Settings** points to a working SMTP server.
4. Open the page from the plugins menu, or at `/identityiq/plugins/pluginPage.jsf?pn=SSLCertificateInventory`.

## Schedule the daily reminder

1. Go to **Setup > Tasks**, find **SSL Certificate Expiry Reminder**, and choose **Schedule**.
2. Set it to **Daily**, for example at 08:00 server time.
3. For the first run, start it manually with **Dry run = true**. The task result lists what *would* be sent, and which certificates have **no app team email**.

How the task behaves:
- From 30 days before expiry, each certificate's app team gets one email per day. Running the task twice in a day does not send duplicates.
- Expired certificates keep getting a daily `[URGENT]` email until they are renewed or removed from the keystore. Turn off **Keep reminding after expiry** to stop that.
- Certificates with no app team email are skipped. Each one appears as a warning in the task result, so the IAM team can fill in the contact.
- Turning off the **Automatic reminders enabled** setting pauses automatic emails. Manual reminders keep working.
- Certificates marked **Ignore** on the page (permanently, or until a date) are skipped and listed in the task result.

## Project layout

```
manifest.xml
build.xml / build.properties
src/com/iiq/plugin/sslcert/
    PluginSettings.java            typed access to the plugin settings
    SSLCertService.java            keystore reading, contacts/ignore storage, email, audit
    SSLCertResource.java           REST: list, config, contacts, ignore, notify
    SSLCertReminderExecutor.java   daily task
ui/page.xhtml, ui/js/sslcerts.js, ui/css/sslcerts.css
import/install/                    imported on first install
import/upgrade/                    imported on upgrade (does NOT overwrite your config)
docs/Custom-SSLCertificateContacts.example.xml        shape of the stored contacts (do not import)
docs/Custom-SSLCertificateInventoryConfig.optional.xml  extra keystores (optional)
```

## Project
Licensed under the [MIT License](LICENSE). See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
