package com.iiq.plugin.sslcert;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import sailpoint.api.SailPointContext;
import sailpoint.object.Attributes;
import sailpoint.object.TaskResult;
import sailpoint.object.TaskSchedule;
import sailpoint.task.BasePluginTaskExecutor;
import sailpoint.tools.Message;

/**
 * Daily task: for every certificate expiring within N days (and, optionally, already
 * expired) send the reminder email to that certificate's app team.
 *
 * Schedule the TaskDefinition "SSL Certificate Expiry Reminder" to run once a day.
 * Safe to run more than once a day: each certificate gets at most one automatic
 * email per calendar day (tracked in SSLCertificateContacts.lastAutoDate).
 *
 * Task arguments (all optional; defaults come from "SSLCertificateInventory Config"):
 *   reminderDays   int      overrides config reminderDays
 *   dryRun         boolean  report what would be sent, send nothing
 */
public class SSLCertReminderExecutor extends BasePluginTaskExecutor {
    @Override public String getPluginName() { return "SSLCertificateInventory"; }

    private static final Log log = LogFactory.getLog(SSLCertReminderExecutor.class);
    private volatile boolean terminate = false;

    @Override
    public void execute(SailPointContext context, TaskSchedule schedule, TaskResult result,
                        Attributes<String, Object> args) throws Exception {

        PluginSettings settings = new PluginSettings(new PluginSettings.Source() {
            public String get(String name) { return getSettingString(name); }
        });
        SSLCertService svc = new SSLCertService(context, settings);

        if (!svc.isAutoEnabled()) {
            result.addMessage(Message.info("Automatic reminders are disabled (plugin setting autoEnabled=false)."));
            return;
        }

        int days = args != null && args.get("reminderDays") != null ? args.getInt("reminderDays") : svc.getReminderDays();
        boolean remindExpired = svc.isRemindExpired();
        boolean dryRun = args != null && args.getBoolean("dryRun");

        List<Map<String, Object>> certs = svc.listCertificates();
        int scanned = 0, due = 0, sent = 0, alreadyToday = 0, failed = 0;
        List<String> sentList = new ArrayList<String>();
        List<String> ignoredList = new ArrayList<String>();
        List<String> noContact = new ArrayList<String>();
        List<String> errors = new ArrayList<String>();
        Set<String> seen = new HashSet<String>();   // same cert can sit in more than one keystore

        for (Map<String, Object> cert : certs) {
            if (terminate) {
                result.addMessage(Message.warn("Task terminated by user."));
                break;
            }
            if (Boolean.TRUE.equals(cert.get("keystoreError"))) {
                errors.add("Keystore '" + cert.get("keystore") + "': " + cert.get("message"));
                continue;
            }
            scanned++;
            String sha = SSLCertService.str(cert.get("sha256"));
            if (!seen.add(sha)) continue;

            long left = ((Number) cert.get("daysLeft")).longValue();
            if (left > days) continue;
            if (left < 0 && !remindExpired) continue;
            due++;

            String label = cert.get("issuedTo") + " [" + cert.get("alias") + "] " + (left < 0 ? "expired " + (-left) + "d ago" : left + "d left");
            if (Boolean.TRUE.equals(cert.get("ignored"))) {
                Object until = cert.get("ignoreUntil");
                ignoredList.add(label + " - ignored " + (until == null ? "permanently" : "until " + until)
                                + " by " + cert.get("ignoredBy") + ": " + cert.get("ignoreReason"));
                continue;
            }
            List<String> to = SSLCertService.toStringList(cert.get("appTeam"));
            if (to.isEmpty()) {
                noContact.add(label);
                continue;
            }
            if (svc.autoSentToday(sha)) {
                alreadyToday++;
                continue;
            }
            if (dryRun) {
                sentList.add("[dry run] " + label + " -> " + SSLCertService.join(to));
                continue;
            }
            try {
                svc.sendTemplate(cert, to);
                sent++;
                sentList.add(label + " -> " + SSLCertService.join(to));
            } catch (Exception e) {
                failed++;
                errors.add(label + ": " + e.getMessage());
                log.error("Reminder failed for " + label, e);
            }
        }

        result.setAttribute("certificatesScanned", scanned);
        result.setAttribute("certificatesDue", due);
        result.setAttribute("remindersSent", sent);
        result.setAttribute("alreadySentToday", alreadyToday);
        result.setAttribute("missingAppTeamEmail", noContact.size());
        result.setAttribute("ignored", ignoredList.size());
        result.setAttribute("ignoredDetails", SSLCertService.join(ignoredList));
        result.setAttribute("failed", failed);
        result.setAttribute("sentDetails", SSLCertService.join(sentList));
        result.setAttribute("noContactDetails", SSLCertService.join(noContact));

        for (String s : sentList) result.addMessage(Message.info("Reminder sent: " + s));
        for (String s : ignoredList) result.addMessage(Message.info("Skipped: " + s));
        for (String s : noContact) result.addMessage(Message.warn("No app team email, reminder NOT sent: " + s));
        for (String s : errors) result.addMessage(Message.error(s));
        if (due == 0) result.addMessage(Message.info("No certificates expire within " + days + " days."));
    }

    @Override
    public boolean terminate() {
        terminate = true;
        return true;
    }
}
