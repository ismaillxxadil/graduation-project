# Twin scope for a recorded capture: write only records whose addresses are all private, link-local or
# multicast, i.e. the victim LAN and its firewall's inside address. Loaded after network/config/lab.zeek.
# Zeek ignores a -f BPF filter on this dataset's pcapng files, so the scope is applied when logging.
# A DNS answer naming an internet address is dropped too, or every looked-up web site would become an asset.

module Scope;

export {
	const nets: set[subnet] = {
		10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32,
		0.0.0.0/32, [fc00::]/7, [fe80::]/10, [ff00::]/8,
	} &redef;
}

function inside(id: conn_id): bool
	{
	return id$orig_h in nets && id$resp_h in nets;
	}

hook Conn::log_policy(rec: Conn::Info, id: Log::ID, filter: Log::Filter)
	{ if ( ! inside(rec$id) ) break; }

hook HTTP::log_policy(rec: HTTP::Info, id: Log::ID, filter: Log::Filter)
	{ if ( ! inside(rec$id) ) break; }

hook SSH::log_policy(rec: SSH::Info, id: Log::ID, filter: Log::Filter)
	{ if ( ! inside(rec$id) ) break; }

hook SSL::log_policy(rec: SSL::Info, id: Log::ID, filter: Log::Filter)
	{ if ( ! inside(rec$id) ) break; }

hook NTLM::log_policy(rec: NTLM::Info, id: Log::ID, filter: Log::Filter)
	{ if ( ! inside(rec$id) ) break; }

hook SMB::log_policy_files(rec: SMB::FileInfo, id: Log::ID, filter: Log::Filter)
	{ if ( ! inside(rec$id) ) break; }

hook SMB::log_policy_mapping(rec: SMB::TreeInfo, id: Log::ID, filter: Log::Filter)
	{ if ( ! inside(rec$id) ) break; }

hook Software::log_policy(rec: Software::Info, id: Log::ID, filter: Log::Filter)
	{ if ( rec$host !in nets ) break; }

hook Known::log_policy_services(rec: Known::ServicesInfo, id: Log::ID, filter: Log::Filter)
	{ if ( rec$host !in nets ) break; }

hook DNS::log_policy(rec: DNS::Info, id: Log::ID, filter: Log::Filter)
	{
	local outside = ! inside(rec$id);
	if ( rec?$answers )
		for ( _, answer in rec$answers )
			if ( is_valid_ip(answer) && to_addr(answer) !in nets )
				outside = T;   # a "break" here would only leave the loop
	if ( outside )
		break;
	}
