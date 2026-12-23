#!/bin/bash
#
# grommunio Meet: prosody, jicofo and jitsi-videobridge for https://FQDN/meet.
#
# This yields the same working configuration as grommunio-meet-setup (shipped
# with the jitsi-meet package), so a meet installed by grommunio-setup works
# without running that script afterwards. Safe to re-run.

LOGFILE=${LOGFILE:-/var/log/grommunio-setup-meet.log}

# Usable both sourced from grommunio-setup and standalone.
if ! declare -F randpw >/dev/null 2>&1 ; then
        _MEET_DATADIR="${DATADIR:-$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)}"
        # shellcheck source=../common/helpers
        . "${_MEET_DATADIR}/common/helpers"
        state_load
fi

[ -z "${FQDN}" ] && FQDN=$(system_fqdn)

# Kept in the 0600 setup state so re-runs reuse them instead of rotating the
# configs out of sync with the registered prosody accounts.
[ -n "${MEET_FOCUS_PASS}" ] || MEET_FOCUS_PASS=$(randpw 32)
[ -n "${MEET_JVB_PASS}" ] || MEET_JVB_PASS=$(randpw 32)
# The brewery nickname must be unique per bridge; keep it stable across runs.
[ -n "${MEET_JVB_NICK}" ] || MEET_JVB_NICK=$(uuidgen)
# STUN/TURN service announced to clients (XEP-0215); grommunio-meet-setup default.
[ -n "${MEET_TURN_HOST}" ] || MEET_TURN_HOST="turn.grommun.io"
[ -n "${MEET_TURN_SECRET}" ] || MEET_TURN_SECRET="c43258756tq0w7894rt6njas98udfznweo87t"
state_set MEET_FOCUS_PASS "${MEET_FOCUS_PASS}"
state_set MEET_JVB_PASS "${MEET_JVB_PASS}"
state_set MEET_JVB_NICK "${MEET_JVB_NICK}"
state_set MEET_TURN_HOST "${MEET_TURN_HOST}"
state_set MEET_TURN_SECRET "${MEET_TURN_SECRET}"
# grommunio-meet-setup keeps its own copy of these secrets; hand it ours so
# that running it afterwards does not register accounts with passwords that
# jvb.conf and jicofo.conf do not have.
mkdir -p /etc/jitsi
( umask 077; printf 'FOCUS_PASS=%s\nJVB_PASS=%s\nJVB_NICK=%s\n' \
        "${MEET_FOCUS_PASS}" "${MEET_JVB_PASS}" "${MEET_JVB_NICK}" > /etc/jitsi/.meet-secrets )

MEET_PLUGINS=/usr/share/jitsi/meet/prosody-plugins
MEET_CERTS=/etc/prosody/certs
MEET_NGINX_CONF=/etc/grommunio-common/nginx/locations.d/grommunio-meet.conf
MEET_SSL_BUNDLE="${SSL_BUNDLE_T:-/etc/grommunio-common/ssl/server-bundle.pem}"
MEET_SSL_KEY="${SSL_KEY_T:-/etc/grommunio-common/ssl/server.key}"

# meet_register USER PASSWORD - prosodyctl register refuses an existing account,
# so recreate it rather than leave the password out of sync with the configs.
meet_register()
{
        local user="$1" pass="$2"
        if prosodyctl register "${user}" "auth.${FQDN}" "${pass}" >>"${LOGFILE}" 2>&1 ; then
                return 0
        fi
        prosodyctl unregister "${user}" "auth.${FQDN}" >>"${LOGFILE}" 2>&1 </dev/null ||
                prosodyctl deluser "${user}@auth.${FQDN}" >>"${LOGFILE}" 2>&1 </dev/null
        prosodyctl register "${user}" "auth.${FQDN}" "${pass}" >>"${LOGFILE}" 2>&1
}

# meet_have_mod NAME - whether prosody can load mod_NAME (from the jitsi
# plugins or prosody itself).
meet_have_mod()
{
        local d
        for d in "${MEET_PLUGINS}" /usr/lib64/prosody/modules /usr/lib/prosody/modules ; do
                [ -f "${d}/mod_$1.lua" ] && return 0
        done
        return 1
}

# meet_gencert HOST - self-signed certificate for HOST unless one is present.
meet_gencert()
{
        local h="$1"
        [ -s "${MEET_CERTS}/${h}.crt" ] && [ -s "${MEET_CERTS}/${h}.key" ] && return 0
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=${h}" \
                -addext "subjectAltName=DNS:${h}" \
                -keyout "${MEET_CERTS}/${h}.key" -out "${MEET_CERTS}/${h}.crt" >>"${LOGFILE}" 2>&1
}

# meet_datapath_encode STRING - prosody's internal storage path encoding
# (util.datamanager: every non-alphanumeric byte becomes %xx).
meet_datapath_encode()
{
        local s="$1" out="" c i
        for (( i = 0; i < ${#s}; i++ )) ; do
                c="${s:i:1}"
                case "${c}" in
                        [a-zA-Z0-9]) out+="${c}" ;;
                        *) out+=$(printf '%%%02x' "'${c}") ;;
                esac
        done
        printf '%s' "${out}"
}

systemctl is-active --quiet prosody && systemctl stop prosody
systemctl is-active --quiet jitsi-videobridge && systemctl stop jitsi-videobridge
systemctl is-active --quiet jitsi-jicofo && systemctl stop jitsi-jicofo

zypper install -y jitsi-jicofo jitsi-meet jitsi-meet-branding-grommunio jitsi-videobridge prosody >>"${LOGFILE}" 2>&1

# smacks (XEP-0198) is not available with every prosody; enable it only if present.
MEET_SMACKS=""
meet_have_mod smacks && MEET_SMACKS='"smacks"; '

mkdir -p /etc/prosody/conf.d
cat > /etc/prosody/prosody.cfg.lua <<EOPROSODYMAIN
admins = { }
modules_enabled = {
        "roster";
        "saslauth";
        "tls";
        "dialback";
        "disco";
        "carbons";
        "pep";
        "private";
        "blocklist";
        "vcard4";
        "vcard_legacy";
        "version";
        "uptime";
        "time";
        "ping";
        "register";
        "admin_adhoc";
        "bosh";
        "websocket";
        ${MEET_SMACKS}
        "mam";
        "lastactivity";
        "pubsub";
        "adhoc";
}

modules_disabled = {
}

pidfile = "/run/prosody/prosody.pid"
allow_registration = false
c2s_require_encryption = true
s2s_require_encryption = true
s2s_secure_auth = false
authentication = "internal_hashed"
archive_expires_after = "1w" -- Remove archived messages after 1 week
log = {
        info = "/var/log/prosody/prosody.log"; -- Change 'info' to 'debug' for verbose logging
        error = "/var/log/prosody/prosody.err";
}
certificates = "certs"
VirtualHost "localhost"
Include 'conf.d/*.cfg.lua'
EOPROSODYMAIN

mkcredfile 0640 prosody "/etc/prosody/conf.d/${FQDN}.cfg.lua"
cat > "/etc/prosody/conf.d/${FQDN}.cfg.lua" <<EOPROSODYHOST
-- grommunio meet
component_admins_as_room_owners = true
plugin_paths = { "${MEET_PLUGINS}" }
muc_mapper_domain_base = "${FQDN}";

external_service_secret = "${MEET_TURN_SECRET}";
external_services = {
     { type = "stun", host = "${MEET_TURN_HOST}", port = 3478 },
     { type = "turn", host = "${MEET_TURN_HOST}", port = 3478, transport = "udp", secret = true, ttl = 86400, algorithm = "turn" },
     { type = "turns", host = "${MEET_TURN_HOST}", port = 443, transport = "tcp", secret = true, ttl = 86400, algorithm = "turn" }
};

cross_domain_bosh = false;
consider_bosh_secure = true;
consider_websocket_secure = true;
-- prosody serves plain http on :5280 behind nginx, so mod_websocket rejects
-- the https Origin unless it is allowed explicitly
cross_domain_websocket = { "https://${FQDN}" };

ssl = {
        protocol = "tlsv1_2+";
        ciphers = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384";
}

unlimited_jids = { "focus@auth.${FQDN}", "jvb@auth.${FQDN}" }
smacks_max_unacked_stanzas = 5;
smacks_hibernation_time = 60;
smacks_max_old_sessions = 1;

VirtualHost "${FQDN}"
    authentication = "anonymous"
    ssl = { key = "${MEET_CERTS}/${FQDN}.key"; certificate = "${MEET_CERTS}/${FQDN}.crt"; }
    modules_enabled = { "bosh"; "websocket"; "external_services"; ${MEET_SMACKS}"ping"; "conference_duration"; "muc_lobby_rooms"; "muc_breakout_rooms"; }
    c2s_require_encryption = false
    lobby_muc = "lobby.${FQDN}"
    breakout_rooms_muc = "breakout.${FQDN}"
    main_muc = "conference.${FQDN}"

Component "conference.${FQDN}" "muc"
    restrict_room_creation = true
    storage = "memory"
    modules_enabled = { "muc_hide_all"; "muc_meeting_id"; "muc_domain_mapper"; "muc_rate_limit"; "muc_password_whitelist"; }
    admins = { "focus@auth.${FQDN}" }
    muc_password_whitelist = { "focus@auth.${FQDN}" }
    muc_room_locking = false
    muc_room_default_public_jids = true

Component "breakout.${FQDN}" "muc"
    restrict_room_creation = true
    storage = "memory"
    modules_enabled = { "muc_hide_all"; "muc_meeting_id"; "muc_domain_mapper"; "muc_rate_limit"; }
    admins = { "focus@auth.${FQDN}" }
    muc_room_locking = false
    muc_room_default_public_jids = true

Component "internal.auth.${FQDN}" "muc"
    storage = "memory"
    modules_enabled = { "muc_hide_all"; "ping"; }
    admins = { "focus@auth.${FQDN}", "jvb@auth.${FQDN}" }
    muc_room_locking = false
    muc_room_default_public_jids = true

VirtualHost "auth.${FQDN}"
    ssl = { key = "${MEET_CERTS}/auth.${FQDN}.key"; certificate = "${MEET_CERTS}/auth.${FQDN}.crt"; }
    modules_enabled = { "limits_exception"; ${MEET_SMACKS}}
    authentication = "internal_hashed"

VirtualHost "recorder.${FQDN}"
    modules_enabled = { ${MEET_SMACKS}}
    authentication = "internal_hashed"

Component "focus.${FQDN}" "client_proxy"
    target_address = "focus@auth.${FQDN}"
Component "speakerstats.${FQDN}" "speakerstats_component"
    muc_component = "conference.${FQDN}"
Component "endconference.${FQDN}" "end_conference"
    muc_component = "conference.${FQDN}"
Component "avmoderation.${FQDN}" "av_moderation_component"
    muc_component = "conference.${FQDN}"
Component "lobby.${FQDN}" "muc"
    storage = "memory"
    restrict_room_creation = true
    muc_room_locking = false
    muc_room_default_public_jids = true
    modules_enabled = { "muc_hide_all"; "muc_rate_limit"; }
Component "metadata.${FQDN}" "room_metadata_component"
    muc_component = "conference.${FQDN}"
    breakout_rooms_component = "breakout.${FQDN}"
EOPROSODYHOST

# The jitsi plugins require lua-cjson, which Leap does not ship: back cjson and
# cjson.safe with prosody's util.json unless a real cjson module is installed.
MEET_LUAVER=$(sed -n '1s/^#!.*lua\([0-9][0-9.]*\).*/\1/p' /usr/bin/prosody 2>/dev/null)
[ -n "${MEET_LUAVER}" ] || MEET_LUAVER=5.1
if [ ! -e "/usr/lib64/lua/${MEET_LUAVER}/cjson.so" ] && [ ! -e "/usr/lib/lua/${MEET_LUAVER}/cjson.so" ] ; then
        mkdir -p "/usr/share/lua/${MEET_LUAVER}/cjson"
        cat > "/usr/share/lua/${MEET_LUAVER}/cjson.lua" <<'EOCJSON'
local json=require"util.json"
return {encode=json.encode,decode=json.decode}
EOCJSON
        cat > "/usr/share/lua/${MEET_LUAVER}/cjson/safe.lua" <<'EOCJSON'
local json=require"util.json"
local M={}
function M.encode(...) local ok,r=pcall(json.encode,...) if ok then return r end return nil,r end
function M.decode(s) local ok,r=pcall(json.decode,s) if ok then return r end return nil,r end
return M
EOCJSON
fi

# jitsi-meet 11509 only ships examples of these
MEET_CONFIG_JS=/srv/jitsi-meet/config.js
MEET_NGINX_TMPL=/usr/share/jitsi/templates/meet/nginx-locations-grommunio-meet.conf.esh
if [ -f "${MEET_NGINX_TMPL}" ] && [ -d /etc/jitsi/meet ] ; then
        MEET_CONFIG_JS="/etc/jitsi/meet/${FQDN}-config.js"
        esh -o "${MEET_NGINX_CONF}" "${MEET_NGINX_TMPL}" \
                fqdn="${FQDN}" config_js_in_etc=true >>"${LOGFILE}" 2>&1
fi

cat > "${MEET_CONFIG_JS}" <<EOCONFIGJS
var config = {
    hosts: {
        domain: '${FQDN}',
        focus: 'focus.${FQDN}',
        muc: 'conference.${FQDN}'
    },
    bosh: '//${FQDN}/meet/http-bind',
    websocket: 'wss://${FQDN}/meet/xmpp-websocket',
    testing: {
    },
    enableNoAudioDetection: true,
    enableNoisyMicDetection: true,
    channelLastN: -1,
    requireDisplayName: true,
    enableWelcomePage: true,
    enableClosePage: true,
    prejoinConfig: {
         enabled: true,
    },
    p2p: {
        enabled: true,
        stunServers: [
            { urls: 'stun:turn.grommunio.com:443' }
        ]
    },
    analytics: {
    },
    deploymentInfo: {
    },
    mouseMoveCallbackInterval: 1000,
    makeJsonParserHappy: 'even if last key had a trailing comma'
};
EOCONFIGJS

# jicofo.sh only reads /etc/jitsi/jicofo/jicofo.conf (and refuses to start
# without it); the unit takes JAVA_SYS_PROPS from /etc/jitsi/jicofo/config.
mkcredfile 0640 jitsi /etc/jitsi/jicofo/jicofo.conf
cat > /etc/jitsi/jicofo/jicofo.conf <<EOJICOFOCONF
jicofo {
  xmpp {
    client {
      client-proxy = "focus.${FQDN}"
      xmpp-domain = "${FQDN}"
      domain = "auth.${FQDN}"
      username = "focus"
      password = "${MEET_FOCUS_PASS}"
      disable-certificate-verification = true
    }
  }
  bridge {
    brewery-jid = "JvbBrewery@internal.auth.${FQDN}"
  }
}
EOJICOFOCONF

install -d -m 0750 /var/log/jitsi
cat > /etc/jitsi/jicofo/config <<EOJICOFOENV
JAVA_SYS_PROPS="-Dnet.java.sip.communicator.SC_LOG_DIR_LOCATION=/var/log/jitsi -Dnet.java.sip.communicator.SC_HOME_DIR_LOCATION=/etc/jitsi -Dnet.java.sip.communicator.SC_HOME_DIR_NAME=jicofo"
EOJICOFOENV
# Newer packages read jitsi-jicofo.conf instead and ship its content as
# .example; this also replaces the shell-style file earlier versions wrote.
if [ -f /etc/jitsi/jicofo/jitsi-jicofo.conf.example ] ; then
        cat /etc/jitsi/jicofo/jitsi-jicofo.conf.example > /etc/jitsi/jicofo/jitsi-jicofo.conf
fi

# jvb and jicofo run with Group=jitsi; their own user groups are not active.
mkcredfile 0640 jitsi /etc/jitsi/videobridge/jvb.conf
cat > /etc/jitsi/videobridge/jvb.conf <<EOVBAPPCONF
videobridge {
  http-servers {
    public {
      host = 0.0.0.0
      port = 9090
      send-server-version = false
    }
    # 8080 is taken by grommunio-web
    private {
      port = 8081
      tls-port = -1
    }
  }
  stats {
    enabled = true
    transports = [
      { type = "muc" }
    ]
  }
  websockets {
    enabled = true
    domain = "${FQDN}:443"
    tls = true
  }
  apis.xmpp-client.configs {
    shard {
      hostname = "localhost"
      domain = "auth.${FQDN}"
      username = "jvb"
      password = "${MEET_JVB_PASS}"
      muc_jids = "JvbBrewery@internal.auth.${FQDN}"
      # The muc_nickname must be unique across all jitsi-videobridge instances
      muc_nickname = "${MEET_JVB_NICK}"
      # MucClientConfiguration only upper-cases the keys: use underscores
      disable_certificate_verification = true
    }
  }
}
ice4j {
  harvest {
    mapping {
      aws.enabled = false
      stun.addresses = [ "meet-jit-si-turnrelay.jitsi.net:443" ]
    }
  }
}
EOVBAPPCONF

# Newer jvb.sh prefer application.conf, which earlier versions of this setup
# wrote; move it aside so the stale file cannot shadow jvb.conf.
if [ -f /etc/jitsi/videobridge/application.conf ] ; then
        mv -f /etc/jitsi/videobridge/application.conf /etc/jitsi/videobridge/application.conf.old
fi

# jvb.sh passes no -Dconfig.file and the unit has no EnvironmentFile, so
# without this drop-in jvb ignores jvb.conf: it runs on built-in defaults
# (private http server on :8080) and never joins the brewery. Skip (and clean
# up) once jvb.sh loads jvb.conf by itself.
MEET_JVB_DROPIN=/etc/systemd/system/jitsi-videobridge.service.d/10-grommunio-config.conf
if grep -qs -- '-Dconfig.file=' /usr/share/jitsi/videobridge/jvb.sh ; then
        rm -f "${MEET_JVB_DROPIN}"
else
        mkdir -p "${MEET_JVB_DROPIN%/*}"
        printf '[Service]\nEnvironment=JAVA_SYS_PROPS=-Dconfig.file=/etc/jitsi/videobridge/jvb.conf\n' >"${MEET_JVB_DROPIN}"
fi

# Prosody certificates: the server certificate for FQDN when available,
# self-signed ones otherwise; existing self-signed ones are kept.
install -d -m 0750 -o root -g prosody "${MEET_CERTS}"
MEET_SELFSIGNED="auth.${FQDN} recorder.${FQDN}"
if [ -s "${MEET_SSL_BUNDLE}" ] && [ -s "${MEET_SSL_KEY}" ] ; then
        cp -fL "${MEET_SSL_BUNDLE}" "${MEET_CERTS}/${FQDN}.crt"
        cp -fL "${MEET_SSL_KEY}" "${MEET_CERTS}/${FQDN}.key"
else
        MEET_SELFSIGNED="${FQDN} ${MEET_SELFSIGNED}"
fi
for h in ${MEET_SELFSIGNED} ; do
        meet_gencert "${h}"
done
chgrp prosody "${MEET_CERTS}"/*.crt "${MEET_CERTS}"/*.key 2>/dev/null
chmod 0644 "${MEET_CERTS}"/*.crt 2>/dev/null
chmod 0640 "${MEET_CERTS}"/*.key 2>/dev/null
# Trust the self-signed ones for jicofo/jvb; drop the link earlier versions
# made to a certificate under /var/lib/prosody.
[ -L "/etc/pki/trust/anchors/auth.${FQDN}.crt" ] && rm -f "/etc/pki/trust/anchors/auth.${FQDN}.crt"
for h in ${MEET_SELFSIGNED} ; do
        [ -f "${MEET_CERTS}/${h}.crt" ] && cp -f "${MEET_CERTS}/${h}.crt" "/etc/pki/trust/anchors/prosody-${h}.crt"
done
update-ca-certificates >>"${LOGFILE}" 2>&1

meet_register focus "${MEET_FOCUS_PASS}"
meet_register jvb "${MEET_JVB_PASS}"

# client_proxy needs focus' presence: subscribe focus.FQDN in focus' roster.
# Written directly as prosodyctl mod_roster_command does not work on all
# prosody versions.
MEET_HOSTDIR="/var/lib/prosody/$(meet_datapath_encode "auth.${FQDN}")"
install -d -o prosody -g prosody -m 0750 "${MEET_HOSTDIR}" "${MEET_HOSTDIR}/roster"
cat > "${MEET_HOSTDIR}/roster/focus.dat" <<EOROSTER
return {
	[false] = { ["pending"] = {}; ["version"] = 2; };
	["focus.${FQDN}"] = { ["groups"] = {}; ["subscription"] = "from"; };
};
EOROSTER
chown prosody:prosody "${MEET_HOSTDIR}/roster/focus.dat"
chmod 0640 "${MEET_HOSTDIR}/roster/focus.dat"

firewall-cmd --add-port=10000/udp --zone=public --permanent >>"${LOGFILE}" 2>&1
firewall-cmd --reload >>"${LOGFILE}" 2>&1

prosodyctl check config >>"${LOGFILE}" 2>&1
systemctl daemon-reload >>"${LOGFILE}" 2>&1
systemctl enable prosody jitsi-videobridge jitsi-jicofo >>"${LOGFILE}" 2>&1
systemctl restart prosody >>"${LOGFILE}" 2>&1
systemctl restart jitsi-videobridge >>"${LOGFILE}" 2>&1
systemctl restart jitsi-jicofo >>"${LOGFILE}" 2>&1
nginx -t >>"${LOGFILE}" 2>&1 && systemctl try-reload-or-restart nginx >>"${LOGFILE}" 2>&1
