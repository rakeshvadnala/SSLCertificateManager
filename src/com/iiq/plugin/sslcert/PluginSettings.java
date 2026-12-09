package com.iiq.plugin.sslcert;

import java.util.List;

/**
 * Typed view of the plugin settings declared in manifest.xml
 * (Global Settings > Plugins > SSL Certificate Inventory > Settings).
 *
 * Built from any source that can return a setting as a String, so the REST
 * resource and the task executor can both pass their own getSettingString().
 */
public class PluginSettings {

    /** Something that returns a plugin setting by name (null when not set). */
    public interface Source {
        String get(String name);
    }

    public static final String CACERTS_PATH        = "cacertsPath";
    public static final String CACERTS_PASSWORD    = "cacertsPassword";
    public static final String CACERTS_TYPE        = "cacertsType";
    public static final String REMINDER_DAYS       = "reminderDays";
    public static final String REMIND_EXPIRED      = "remindExpired";
    public static final String AUTO_ENABLED        = "autoEnabled";
    public static final String CC_EMAILS           = "ccEmails";
    public static final String ALLOWED_DOMAINS     = "allowedEmailDomains";

    public static final String DEFAULT_CACERTS = "${java.home}/lib/security/cacerts";

    private final Source src;

    public PluginSettings(Source src) {
        this.src = src;
    }

    private String raw(String name) {
        try {
            String v = src == null ? null : src.get(name);
            return v == null || v.trim().isEmpty() ? null : v.trim();
        } catch (Exception e) {
            return null;
        }
    }

    public String getCacertsPath()     { String v = raw(CACERTS_PATH); return v == null ? DEFAULT_CACERTS : v; }
    public String getCacertsPassword() { String v = raw(CACERTS_PASSWORD); return v == null ? "changeit" : v; }
    public String getCacertsType()     { String v = raw(CACERTS_TYPE); return v == null ? "PKCS12" : v; }
    public int getReminderDays()       { try { return Integer.parseInt(raw(REMINDER_DAYS)); } catch (Exception e) { return 30; } }
    public boolean isRemindExpired()   { String v = raw(REMIND_EXPIRED); return v == null || Boolean.parseBoolean(v); }
    public boolean isAutoEnabled()     { String v = raw(AUTO_ENABLED); return v == null || Boolean.parseBoolean(v); }
    public List<String> getCcEmails()  { return SSLCertService.toStringList(raw(CC_EMAILS)); }
    public List<String> getAllowedDomains() { return SSLCertService.toStringList(raw(ALLOWED_DOMAINS)); }
}
