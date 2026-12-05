# What the probes log, on top of Zeek's default protocol logs
# (conn, dhcp, dns, http, ssh, smb_*, ntlm, postgresql, ...).
# Loaded by start-zeek.sh. Nothing here is specific to this lab's addresses.

@load policy/protocols/ssh/software          # SSH banners            -> software.log
@load policy/protocols/http/software         # Server / X-Powered-By  -> software.log
@load policy/protocols/conn/known-services   # confirmed services     -> known_services.log

redef LogAscii::use_json = T;

# Track every host, not only Site::local_nets, so any addressing plan works.
redef Software::asset_tracking = ALL_HOSTS;
redef Known::service_tracking = ALL_HOSTS;

# PostgreSQL sends its version in clear after login (ParameterStatus server_version).
module PostgreSQL;

export {
	redef enum Software::Type += { SERVER };
}

event PostgreSQL::parameter_status(c: connection, name: string, value: string)
	{
	if ( name == "server_version" )
		Software::found(c$id, Software::Info($host=c$id$resp_h, $host_p=c$id$resp_p,
		                                     $software_type=SERVER,
		                                     $unparsed_version=cat("PostgreSQL/", value)));
	}
