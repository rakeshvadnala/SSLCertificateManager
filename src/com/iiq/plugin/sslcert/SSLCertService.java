package com.iiq.plugin.sslcert;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.regex.Pattern;

import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import sailpoint.api.SailPointContext;
import sailpoint.object.AuditEvent;
import sailpoint.object.Custom;
import sailpoint.object.EmailOptions;
import sailpoint.object.EmailTemplate;
import sailpoint.tools.GeneralException;

/**
 * Shared logic for the REST resource and the daily reminder task.
 *
 *  - Reads certificates from the keystores listed in the Custom object
 *    "SSLCertificateInventory Config".
 *  - Stores app team emails and reminder history in the Custom object
 *    "SSLCertificateContacts", keyed by the certificate's SHA-256 fingerprint
 *    (stable across alias renames and keystore copies).
 *  - Sends emails through IIQ's configured mail server.
 */
public class SSLCertService {

    private static final Log log = LogFactory.getLog(SSLCertService.class);

    public static final String PLUGIN_NAME     = "SSLCertificateInventory";
    public static final String CONFIG_CUSTOM   = "SSLCertificateInventory Config";
    public static final String CONTACTS_CUSTOM = "SSLCertificateContacts";
    public static final String EMAIL_TEMPLATE  = "SSL Certificate Expiry Reminder";
    public static final String TASK_NAME       = "SSL Certificate Expiry Reminder";

    public static final String TYPE_MANUAL = "manual";
    public static final String TYPE_AUTO   = "auto";

    private static final Pattern EMAIL = Pattern.compile("^[^\\s@,;]+@[^\\s@,;]+\\.[^\\s@,;]+$");
    private static final Object LOCK = new Object();

    private final SailPointContext ctx;
    private final PluginSettings settings;

    public SSLCertService(SailPointContext ctx, PluginSettings settings) {
        this.ctx = ctx;
        this.settings = settings;
    }

    /* ======================================================================
     * Configuration (plugin settings; extra keystores optionally in a Custom)
     * ====================================================================== */

    public int getReminderDays()           { return settings.getReminderDays(); }
    public boolean isRemindExpired()       { return settings.isRemindExpired(); }
    public boolean isAutoEnabled()         { return settings.isAutoEnabled(); }
    public List<String> getDefaultCc()     { return settings.getCcEmails(); }
    public List<String> getAllowedDomains() { return settings.getAllowedDomains(); }

    public Map<String, Object> getPublicConfig() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("reminderDays", getReminderDays());
        m.put("remindExpired", isRemindExpired());
        m.put("autoEnabled", isAutoEnabled());
        m.put("taskName", TASK_NAME);
        m.put("defaultCc", getDefaultCc());
        m.put("cacertsPath", expandPath(settings.getCacertsPath()));   // shown in the UI, never the password
        return m;
    }

    /**
     * Keystores to scan: the cacerts from plugin settings first, then any entries in
     * Custom "SSLCertificateInventory Config" -> additionalKeystores (optional object).
     */
    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> keystoreDefs() throws GeneralException {
        List<Map<String, Object>> defs = new ArrayList<Map<String, Object>>();
        Map<String, Object> cacerts = new LinkedHashMap<String, Object>();
        cacerts.put("label", "JRE cacerts");
        cacerts.put("path", settings.getCacertsPath());
        cacerts.put("type", settings.getCacertsType());
        cacerts.put("password", settings.getCacertsPassword());
        defs.add(cacerts);

        Custom extra = ctx.getObjectByName(Custom.class, CONFIG_CUSTOM);
        Object list = extra == null ? null : extra.get("additionalKeystores");
        if (list instanceof List) {
            for (Object o : (List<Object>) list) if (o instanceof Map) defs.add((Map<String, Object>) o);
        }
        return defs;
    }

    /* ======================================================================
     * Reading keystores
     * ====================================================================== */

    public List<Map<String, Object>> listCertificates() throws GeneralException {
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        Map<String, Object> contacts = contactsMap();

        for (Map<String, Object> def : keystoreDefs()) {
            if (!toBool(def.get("enabled"), true)) continue;

            String label = str(def.get("label"));
            String path  = expandPath(str(def.get("path")));
            String type  = str(def.get("type"));
            String pass  = decryptIfNeeded(str(def.get("password")));
            if (label == null) label = path;

            try {
                KeyStore store = load(path, type, pass);
                Enumeration<String> aliases = store.aliases();
                while (aliases.hasMoreElements()) {
                    String alias = aliases.nextElement();
                    Certificate cert = store.getCertificate(alias);
                    if (!(cert instanceof X509Certificate)) continue;
                    Map<String, Object> row = describe((X509Certificate) cert);
                    row.put("alias", alias);
                    row.put("keystore", label);
                    row.put("entryType", store.isKeyEntry(alias) ? "Private Key Entry" : "Trusted Certificate");
                    Certificate[] chain = store.isKeyEntry(alias) ? store.getCertificateChain(alias) : null;
                    row.put("chainLength", chain == null ? 1 : chain.length);
                    mergeContact(row, contacts);
                    out.add(row);
                }
            } catch (Exception e) {
                // One bad keystore must not hide the others: report it as a row-less warning.
                log.error("Unable to read keystore " + label + " (" + path + ")", e);
                Map<String, Object> err = new LinkedHashMap<String, Object>();
                err.put("keystoreError", true);
                err.put("keystore", label);
                err.put("message", e.getMessage());
                out.add(err);
            }
        }
        out.addAll(samlCertificates(contacts));
        return out;
    }

    /** IdP signing certificates stored in the "SAML" Configuration object (one SAMLConfig per entry). */
    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> samlCertificates(Map<String, Object> contacts) {
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        try {
            sailpoint.object.Configuration saml = ctx.getObjectByName(sailpoint.object.Configuration.class, "SAML");
            if (saml == null || saml.getAttributes() == null) return out;
            for (String key : saml.getAttributes().keySet()) {
                Object v = saml.get(key);
                if (!(v instanceof sailpoint.object.SAMLConfig)) continue;
                sailpoint.object.SAMLConfig sc = (sailpoint.object.SAMLConfig) v;
                String pem = sc.getIdpPublicKey();
                if (pem == null || pem.trim().length() == 0) continue;
                try {
                    X509Certificate c = (X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                        .generateCertificate(new java.io.ByteArrayInputStream(pem.trim().getBytes("UTF-8")));
                    Map<String, Object> row = describe(c);
                    row.put("alias", "saml-" + key);
                    row.put("keystore", "IIQ SAML Configuration");
                    row.put("entryType", "Trusted Certificate");
                    row.put("chainLength", 1);
                    row.put("usedBy", list("SSO (SAML IdP signing): " + key));
                    mergeContact(row, contacts);
                    out.add(row);
                } catch (Exception e) {
                    log.error("Unable to parse SAML IdP certificate for " + key, e);
                }
            }
        } catch (Exception e) {
            log.error("Unable to read the SAML configuration", e);
        }
        return out;
    }

    private KeyStore load(String path, String type, String pass) throws Exception {
        File f = new File(path);
        if (!f.isFile()) throw new GeneralException("Keystore file not found: " + path);
        char[] pw = pass == null ? null : pass.toCharArray();
        List<String> types = new ArrayList<String>();
        if (type != null && type.trim().length() > 0) types.add(type.trim());
        for (String t : new String[] { "PKCS12", "JKS" }) if (!types.contains(t)) types.add(t);

        Exception last = null;
        for (String t : types) {
            InputStream in = null;
            try {
                in = new FileInputStream(f);
                KeyStore ks = KeyStore.getInstance(t);
                ks.load(in, pw);
                return ks;
            } catch (Exception e) {
                last = e;
            } finally {
                if (in != null) try { in.close(); } catch (Exception ignore) { }
            }
        }
        throw last;
    }

    private Map<String, Object> describe(X509Certificate c) throws Exception {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        String subject = c.getSubjectX500Principal().getName();
        String issuer  = c.getIssuerX500Principal().getName();
        m.put("issuedTo", cn(subject));
        m.put("subjectDN", subject);
        m.put("issuedBy", cn(issuer));
        m.put("issuerDN", issuer);
        m.put("validFrom", iso(c.getNotBefore()));
        m.put("validTo", iso(c.getNotAfter()));
        m.put("daysLeft", daysLeft(c.getNotAfter()));
        m.put("serial", colon(c.getSerialNumber().toByteArray()));
        m.put("version", c.getVersion());
        m.put("signatureAlgorithm", c.getSigAlgName());
        m.put("sha256", colon(MessageDigest.getInstance("SHA-256").digest(c.getEncoded())));
        m.put("selfSigned", subject.equals(issuer));

        PublicKey pk = c.getPublicKey();
        m.put("keyAlgorithm", pk.getAlgorithm());
        int size = 0;
        if (pk instanceof RSAPublicKey) size = ((RSAPublicKey) pk).getModulus().bitLength();
        else if (pk instanceof ECPublicKey) size = ((ECPublicKey) pk).getParams().getCurve().getField().getFieldSize();
        else if (pk instanceof DSAPublicKey) size = ((DSAPublicKey) pk).getParams().getP().bitLength();
        m.put("keySize", size);

        List<String> sans = new ArrayList<String>();
        Collection<List<?>> alt = c.getSubjectAlternativeNames();
        if (alt != null) for (List<?> e : alt) if (e.size() > 1) sans.add(String.valueOf(e.get(1)));
        m.put("sans", sans);

        List<String> ku = new ArrayList<String>();
        boolean[] k = c.getKeyUsage();
        String[] names = { "Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment",
                           "Key Agreement", "Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only" };
        if (k != null) for (int i = 0; i < k.length && i < names.length; i++) if (k[i]) ku.add(names[i]);
        m.put("keyUsage", ku);

        List<String> eku = new ArrayList<String>();
        List<String> ekuOids = c.getExtendedKeyUsage();
        if (ekuOids != null) for (String oid : ekuOids) eku.add(ekuName(oid));
        m.put("extKeyUsage", eku);
        m.put("usedBy", new ArrayList<String>());
        return m;
    }

    /* ======================================================================
     * App team contacts (Custom object "SSLCertificateContacts")
     *   attributes: { "<sha256>" : { alias, issuedTo, emails[], lastReminded,
     *                               lastReminderType, lastReminderBy,
     *                               lastAutoDate, updatedBy, updated } }
     * ====================================================================== */

    @SuppressWarnings("unchecked")
    private Map<String, Object> contactsMap() throws GeneralException {
        Custom c = ctx.getObjectByName(Custom.class, CONTACTS_CUSTOM);
        if (c == null || c.getAttributes() == null) return Collections.emptyMap();
        Map<String, Object> m = new HashMap<String, Object>();
        for (String key : c.getAttributes().keySet()) m.put(key, c.get(key));
        return m;
    }

    @SuppressWarnings("unchecked")
    private void mergeContact(Map<String, Object> row, Map<String, Object> contacts) {
        Object o = contacts.get(row.get("sha256"));
        List<String> emails = new ArrayList<String>();
        boolean ignored = false;
        if (o instanceof Map) {
            Map<String, Object> c = (Map<String, Object>) o;
            emails = toStringList(c.get("emails"));
            row.put("lastReminded", c.get("lastReminded"));
            row.put("lastReminderType", c.get("lastReminderType"));
            row.put("lastReminderBy", c.get("lastReminderBy"));
            ignored = isIgnored(c);
            if (ignored) {
                row.put("ignoreReason", c.get("ignoreReason"));
                row.put("ignoreUntil", c.get("ignoreUntil"));
                row.put("ignoredBy", c.get("ignoredBy"));
                row.put("ignoredOn", c.get("ignoredOn"));
            }
        }
        row.put("appTeam", emails);
        row.put("ignored", ignored);
    }

    /** Ignored now = ignored flag set and (no end date, or end date not yet passed). */
    public static boolean isIgnored(Map<String, Object> entry) {
        if (entry == null || !toBool(entry.get("ignored"), false)) return false;
        String until = str(entry.get("ignoreUntil"));
        return until == null || until.trim().isEmpty() || today().compareTo(until.trim()) <= 0;
    }

    /**
     * Ignore (skip) reminders for one certificate, permanently or until a date (yyyy-MM-dd, inclusive),
     * or resume reminders with ignore=false.
     */
    public void setIgnore(String sha256, String alias, String issuedTo, boolean ignore,
                          String reason, String until, String user) throws GeneralException {
        Map<String, Object> extra = new HashMap<String, Object>();
        if (ignore) {
            if (reason == null || reason.trim().isEmpty()) throw new GeneralException("A reason is required to ignore a certificate");
            if (until != null && !until.trim().isEmpty()) {
                if (!until.matches("\\d{4}-\\d{2}-\\d{2}")) throw new GeneralException("Ignore-until date must be yyyy-MM-dd");
                if (until.compareTo(today()) < 0) throw new GeneralException("Ignore-until date is in the past");
            } else {
                until = null;
            }
            extra.put("ignored", true);
            extra.put("ignoreReason", reason.trim());
            extra.put("ignoreUntil", until);
            extra.put("ignoredBy", user);
            extra.put("ignoredOn", iso(new Date()));
        } else {
            extra.put("ignored", false);
            extra.put("ignoreReason", null);
            extra.put("ignoreUntil", null);
            extra.put("resumedBy", user);
            extra.put("resumedOn", iso(new Date()));
        }
        updateContact(sha256, alias, issuedTo, user, null, extra);
        audit(ignore ? "SSLCertReminderIgnored" : "SSLCertReminderResumed", alias, user,
              ignore ? "until=" + (until == null ? "permanent" : until) + "; reason=" + reason : "resumed");
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> getContact(String sha256) throws GeneralException {
        Object o = contactsMap().get(sha256);
        return o instanceof Map ? (Map<String, Object>) o : null;
    }

    public List<String> getEmails(String sha256) throws GeneralException {
        Map<String, Object> c = getContact(sha256);
        return c == null ? new ArrayList<String>() : toStringList(c.get("emails"));
    }

    /** Save (or clear, with an empty list) the app team emails for one certificate. */
    public void saveContact(String sha256, String alias, String issuedTo, List<String> emails, String user)
            throws GeneralException {
        validateEmails(emails, true);
        updateContact(sha256, alias, issuedTo, user, emails, null);
        audit("SSLCertContactUpdate", alias, user, "emails=" + join(emails));
    }

    /** Record that a reminder went out. */
    public void markReminded(String sha256, String alias, String type, String user) throws GeneralException {
        Map<String, Object> extra = new HashMap<String, Object>();
        extra.put("lastReminded", iso(new Date()));
        extra.put("lastReminderType", type);
        extra.put("lastReminderBy", user);
        if (TYPE_AUTO.equals(type)) extra.put("lastAutoDate", today());
        updateContact(sha256, alias, null, user, null, extra);
    }

    public boolean autoSentToday(String sha256) throws GeneralException {
        Map<String, Object> c = getContact(sha256);
        return c != null && today().equals(c.get("lastAutoDate"));
    }

    @SuppressWarnings("unchecked")
    private void updateContact(String sha256, String alias, String issuedTo, String user,
                               List<String> emails, Map<String, Object> extra) throws GeneralException {
        if (sha256 == null || sha256.trim().isEmpty()) throw new GeneralException("sha256 is required");
        synchronized (LOCK) {
            Custom c = ctx.getObjectByName(Custom.class, CONTACTS_CUSTOM);
            if (c == null) {
                c = new Custom();
                c.setName(CONTACTS_CUSTOM);
            } else {
                // make sure we work on the latest committed copy
                ctx.decache(c);
                c = ctx.getObjectByName(Custom.class, CONTACTS_CUSTOM);
            }
            Object cur = c.get(sha256);
            Map<String, Object> entry = cur instanceof Map
                    ? new LinkedHashMap<String, Object>((Map<String, Object>) cur)
                    : new LinkedHashMap<String, Object>();
            if (alias != null) entry.put("alias", alias);
            if (issuedTo != null) entry.put("issuedTo", issuedTo);
            if (emails != null) {
                entry.put("emails", new ArrayList<String>(emails));
                entry.put("updatedBy", user);
                entry.put("updated", iso(new Date()));
            }
            if (extra != null) entry.putAll(extra);
            c.put(sha256, entry);
            ctx.saveObject(c);
            ctx.commitTransaction();
        }
    }

    /* ======================================================================
     * Email
     * ====================================================================== */

    /** Manual send from the UI: the user may have edited the subject and body. */
    public void sendCustom(Map<String, Object> cert, List<String> to, List<String> cc,
                           String subject, String body, String user) throws GeneralException {
        validateEmails(to, false);
        validateEmails(cc, true);
        EmailTemplate t = new EmailTemplate();
        t.setName("SSL Certificate Reminder (manual)");
        t.setSubject(subject);
        t.setBody("<pre style=\"font-family:Consolas,Menlo,monospace;font-size:13px\">" + escapeHtml(body) + "</pre>");
        List<String> allCc = merge(cc, getDefaultCc());
        if (!allCc.isEmpty()) t.setCc(join(allCc));
        ctx.sendEmailNotification(t, new EmailOptions(to, new HashMap<String, Object>()));
        String sha = str(cert.get("sha256"));
        markReminded(sha, str(cert.get("alias")), TYPE_MANUAL, user);
        audit("SSLCertReminder", str(cert.get("alias")), user, "manual; to=" + join(to));
    }

    /** Scheduled send: uses the editable EmailTemplate "SSL Certificate Expiry Reminder". */
    public void sendTemplate(Map<String, Object> cert, List<String> to) throws GeneralException {
        EmailTemplate tpl = ctx.getObjectByName(EmailTemplate.class, EMAIL_TEMPLATE);
        if (tpl == null) throw new GeneralException("EmailTemplate '" + EMAIL_TEMPLATE + "' not found");
        EmailTemplate t = (EmailTemplate) tpl.deepCopy((sailpoint.tools.xml.XMLReferenceResolver) ctx);   // don't modify the stored template
        List<String> cc = getDefaultCc();
        if (!cc.isEmpty()) t.setCc(join(cc));

        long days = toLong(cert.get("daysLeft"));
        Map<String, Object> v = new HashMap<String, Object>();
        v.put("cn", cert.get("issuedTo"));
        v.put("issuedBy", cert.get("issuedBy"));
        v.put("subjectDN", cert.get("subjectDN"));
        v.put("alias", cert.get("alias"));
        v.put("keystore", cert.get("keystore"));
        v.put("serial", cert.get("serial"));
        v.put("sha256", cert.get("sha256"));
        v.put("validFrom", displayDate(str(cert.get("validFrom"))));
        v.put("expiresOn", displayDate(str(cert.get("validTo"))));
        v.put("daysLeft", days);
        v.put("daysAgo", Math.abs(days));
        v.put("expired", days < 0);
        v.put("sans", join(toStringList(cert.get("sans"))));
        ctx.sendEmailNotification(t, new EmailOptions(to, v));
        markReminded(str(cert.get("sha256")), str(cert.get("alias")), TYPE_AUTO, "Scheduled Task");
    }

    public void validateEmails(List<String> list, boolean allowEmpty) throws GeneralException {
        if ((list == null || list.isEmpty()) && !allowEmpty) throw new GeneralException("At least one email address is required");
        if (list == null) return;
        List<String> domains = getAllowedDomains();
        for (String e : list) {
            if (e == null || !EMAIL.matcher(e).matches()) throw new GeneralException("Invalid email address: " + e);
            if (!domains.isEmpty()) {
                String d = e.substring(e.indexOf('@') + 1).toLowerCase();
                boolean ok = false;
                for (String a : domains) if (d.equals(a.toLowerCase()) || d.endsWith("." + a.toLowerCase())) ok = true;
                if (!ok) throw new GeneralException("Email domain not allowed: " + e);
            }
        }
    }

    /* ======================================================================
     * Audit
     * ====================================================================== */

    private void audit(String action, String target, String user, String detail) {
        try {
            AuditEvent ev = new AuditEvent();
            ev.setAction(action);
            ev.setSource(user);
            ev.setTarget(target);
            ev.setString1(detail != null && detail.length() > 450 ? detail.substring(0, 450) : detail);
            ctx.saveObject(ev);
            ctx.commitTransaction();
        } catch (Exception e) {
            log.warn("Could not write audit event " + action, e);
        }
    }

    /* ======================================================================
     * Helpers
     * ====================================================================== */

    public Map<String, Object> findBySha(List<Map<String, Object>> certs, String sha) {
        for (Map<String, Object> c : certs) if (sha != null && sha.equals(c.get("sha256"))) return c;
        return null;
    }

    private String decryptIfNeeded(String pw) throws GeneralException {
        if (pw != null && pw.contains(":ACP:")) return ctx.decrypt(pw);
        return pw;
    }

    private static String expandPath(String p) {
        if (p == null) return null;
        return p.replace("${java.home}", System.getProperty("java.home"))
                .replace("${catalina.base}", String.valueOf(System.getProperty("catalina.base")))
                .replace("${catalina.home}", String.valueOf(System.getProperty("catalina.home")));
    }

    private static String cn(String dn) {
        try {
            LdapName ln = new LdapName(dn);
            List<Rdn> rdns = new ArrayList<Rdn>(ln.getRdns());
            Collections.reverse(rdns);
            for (String type : new String[] { "CN", "OU", "O" })
                for (Rdn r : rdns) if (type.equalsIgnoreCase(r.getType())) return String.valueOf(r.getValue());
        } catch (Exception ignore) { }
        return dn;
    }

    private static String ekuName(String oid) {
        if ("1.3.6.1.5.5.7.3.1".equals(oid)) return "TLS Web Server Authentication";
        if ("1.3.6.1.5.5.7.3.2".equals(oid)) return "TLS Web Client Authentication";
        if ("1.3.6.1.5.5.7.3.3".equals(oid)) return "Code Signing";
        if ("1.3.6.1.5.5.7.3.4".equals(oid)) return "Email Protection";
        if ("1.3.6.1.5.5.7.3.8".equals(oid)) return "Time Stamping";
        if ("1.3.6.1.5.5.7.3.9".equals(oid)) return "OCSP Signing";
        return oid;
    }

    public static long daysLeft(Date notAfter) {
        return (long) Math.floor((notAfter.getTime() - System.currentTimeMillis()) / 86400000d);
    }

    private static String colon(byte[] b) {
        // strip the sign byte BigInteger adds for positive serials
        int start = (b.length > 1 && b[0] == 0) ? 1 : 0;
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < b.length; i++) {
            if (sb.length() > 0) sb.append(':');
            sb.append(String.format("%02X", b[i]));
        }
        return sb.toString();
    }

    private static String iso(Date d) {
        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'");
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return f.format(d);
    }

    static String today() {
        return new SimpleDateFormat("yyyy-MM-dd").format(new Date());   // server local date
    }

    private static String displayDate(String iso) {
        try {
            SimpleDateFormat in = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'");
            in.setTimeZone(TimeZone.getTimeZone("UTC"));
            return new SimpleDateFormat("dd MMM yyyy").format(in.parse(iso));
        } catch (Exception e) {
            return iso;
        }
    }

    public static String escapeHtml(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (char ch : s.toCharArray()) {
            switch (ch) {
                case '<': sb.append("&lt;"); break;
                case '>': sb.append("&gt;"); break;
                case '&': sb.append("&amp;"); break;
                case '"': sb.append("&quot;"); break;
                case '\'': sb.append("&#39;"); break;
                default: sb.append(ch);
            }
        }
        return sb.toString();
    }

    public static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    public static String join(List<String> l) {
        if (l == null) return "";
        StringBuilder sb = new StringBuilder();
        for (String s : l) { if (sb.length() > 0) sb.append(','); sb.append(s); }
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    public static List<String> toStringList(Object o) {
        List<String> out = new ArrayList<String>();
        if (o instanceof Collection) {
            for (Object x : (Collection<Object>) o) if (x != null && String.valueOf(x).trim().length() > 0) out.add(String.valueOf(x).trim());
        } else if (o != null) {
            for (String s : String.valueOf(o).split("[,;\\s]+")) if (s.trim().length() > 0) out.add(s.trim());
        }
        return out;
    }

    private static List<String> merge(List<String> a, List<String> b) {
        Set<String> s = new LinkedHashSet<String>();
        if (a != null) s.addAll(a);
        if (b != null) s.addAll(b);
        return new ArrayList<String>(s);
    }

    private static int toInt(Object o, int def) {
        try { return o == null ? def : Integer.parseInt(String.valueOf(o).trim()); } catch (Exception e) { return def; }
    }

    private static long toLong(Object o) {
        try { return o == null ? 0 : Long.parseLong(String.valueOf(o).trim()); } catch (Exception e) { return 0; }
    }

    private static boolean toBool(Object o, boolean def) {
        return o == null ? def : Boolean.parseBoolean(String.valueOf(o).trim());
    }

    static List<String> list(String... s) {
        return new ArrayList<String>(Arrays.asList(s));
    }
}
