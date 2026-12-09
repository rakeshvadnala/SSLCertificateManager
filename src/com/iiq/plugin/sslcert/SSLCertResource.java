package com.iiq.plugin.sslcert;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import sailpoint.rest.plugin.BasePluginResource;
import sailpoint.rest.plugin.RequiredRight;

/**
 * REST endpoints, served at  /identityiq/plugin/rest/sslcerts/...
 *
 *   GET  sslcerts/list      certificates from all configured keystores + saved app team emails
 *   GET  sslcerts/config    reminder settings shown in the UI banner
 *   POST sslcerts/contacts  {sha256, alias, issuedTo, emails[]}  save or clear app team emails
 *   POST sslcerts/ignore    {sha256, alias, issuedTo, ignore, reason, until}  skip / resume reminders
 *   POST sslcerts/notify    {sha256, alias, to[], cc[], subject, body}  send a reminder now
 *
 * For IIQ 9.x (Jakarta), change the jakarta.ws.rs imports to jakarta.ws.rs.
 */
@Path("sslcerts")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
public class SSLCertResource extends BasePluginResource {

    private static final Log log = LogFactory.getLog(SSLCertResource.class);
    public static final String RIGHT = "SSLCertInventoryRight";

    @Override
    public String getPluginName() {
        return SSLCertService.PLUGIN_NAME;
    }

    private SSLCertService svc() {
        PluginSettings settings = new PluginSettings(new PluginSettings.Source() {
            public String get(String name) { return getSettingString(name); }
        });
        return new SSLCertService(getContext(), settings);
    }

    private String user() {
        try { return getLoggedInUserName(); } catch (Exception e) { return "unknown"; }
    }

    @GET
    @Path("list")
    @RequiredRight(RIGHT)
    public Response list() {
        try {
            return Response.ok(svc().listCertificates()).build();
        } catch (Exception e) {
            return error(e);
        }
    }

    @GET
    @Path("config")
    @RequiredRight(RIGHT)
    public Response config() {
        try {
            return Response.ok(svc().getPublicConfig()).build();
        } catch (Exception e) {
            return error(e);
        }
    }

    @POST
    @Path("contacts")
    @RequiredRight(RIGHT)
    public Response saveContacts(Map<String, Object> req) {
        try {
            String sha = SSLCertService.str(req.get("sha256"));
            List<String> emails = SSLCertService.toStringList(req.get("emails"));
            svc().saveContact(sha, SSLCertService.str(req.get("alias")), SSLCertService.str(req.get("issuedTo")), emails, user());
            return ok("saved");
        } catch (Exception e) {
            return error(e);
        }
    }

    /** {sha256, alias, issuedTo, ignore:true|false, reason, until:"yyyy-MM-dd"|null} */
    @POST
    @Path("ignore")
    @RequiredRight(RIGHT)
    public Response ignore(Map<String, Object> req) {
        try {
            boolean ignore = Boolean.parseBoolean(String.valueOf(req.get("ignore")));
            svc().setIgnore(SSLCertService.str(req.get("sha256")), SSLCertService.str(req.get("alias")),
                            SSLCertService.str(req.get("issuedTo")), ignore,
                            SSLCertService.str(req.get("reason")), SSLCertService.str(req.get("until")), user());
            return ok(ignore ? "ignored" : "resumed");
        } catch (Exception e) {
            return error(e);
        }
    }

    @POST
    @Path("notify")
    @RequiredRight(RIGHT)
    public Response notify(Map<String, Object> req) {
        try {
            SSLCertService s = svc();
            String sha = SSLCertService.str(req.get("sha256"));
            // Never trust certificate details from the browser: look the cert up on the server.
            Map<String, Object> cert = s.findBySha(s.listCertificates(), sha);
            if (cert == null) {
                return Response.status(Response.Status.NOT_FOUND).entity(msg("Certificate not found: " + sha)).build();
            }
            List<String> to = SSLCertService.toStringList(req.get("to"));
            List<String> cc = SSLCertService.toStringList(req.get("cc"));
            String subject = SSLCertService.str(req.get("subject"));
            String body = SSLCertService.str(req.get("body"));
            if (subject == null || subject.trim().isEmpty() || body == null || body.trim().isEmpty()) {
                return Response.status(Response.Status.BAD_REQUEST).entity(msg("Subject and message are required")).build();
            }
            s.sendCustom(cert, to, cc, subject, body, user());
            return ok("sent");
        } catch (Exception e) {
            return error(e);
        }
    }

    private Response ok(String status) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("status", status);
        return Response.ok(m).build();
    }

    private Map<String, Object> msg(String text) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("message", text);
        return m;
    }

    private Response error(Exception e) {
        log.error("SSLCertificateInventory REST error", e);
        return Response.status(Response.Status.INTERNAL_SERVER_ERROR).entity(msg(e.getMessage())).build();
    }
}
