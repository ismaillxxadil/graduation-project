# What the probes log, on top of Zeek's default protocol logs
# (conn, dhcp, dns, http, ssh, smb_*, ntlm, postgresql, ...).
# Loaded by start-zeek.sh. Nothing here is specific to this lab's addresses.

@load policy/protocols/ssh/software          # SSH banners            -> software.log
@load policy/protocols/http/software         # Server / X-Powered-By  -> software.log
@load policy/protocols/conn/known-services   # confirmed services     -> known_services.log
@load policy/protocols/dhcp/software         # DHCP vendor class      -> software.log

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

# An NTLM server states its own Windows version (major.minor.build) in every challenge. Logged as
# "Windows NT 6.1.7601" so Module 5 reads it like any other self-stated OS. The type is not a
# SERVER one: it names the host's OS, not the product on that port. Samba answers with a made-up
# "6.1" and build 0, so a zero build is no statement (real Windows always sends its build).
module NTLM;

export {
	redef enum Software::Type += { OS };
}

event ntlm_challenge(c: connection, challenge: NTLM::Challenge)
	{
	if ( challenge?$version && challenge$version$build > 0 )
		Software::found(c$id, Software::Info($host=c$id$resp_h, $host_p=c$id$resp_p, $software_type=OS,
		                                     $unparsed_version=fmt("Windows NT %d.%d.%d", challenge$version$major,
		                                     challenge$version$minor, challenge$version$build)));
	}

# Edge latency for W(e) (NotLine eq. 2): the TCP handshake round trip as the probe sees it,
# from the client's SYN to the client's first ACK. Empty when the handshake was not seen.
module Conn;

redef record Conn::Info += {
	rtt: interval &log &optional;
};

event connection_first_ACK(c: connection)
	{
	# Only a seen handshake: the SYN came first (so start_time is the SYN) and the SYN-ACK followed.
	if ( c?$conn && c$history[0:1] == "S" && "h" in c$history && ! c$conn?$rtt )
		c$conn$rtt = network_time() - c$start_time;
	}

# Passive OS fingerprint (NotLine 4.2): the TCP/IP fields of each side's first SYN, written in
# p0f v3's signature layout ver:ttl:olen:mss:wsize,scale:olayout:quirks:pclass so that p0f's
# database can classify it (Module 5 does that, not Zeek). orig_syn is the client's SYN,
# resp_syn the server's SYN-ACK. Zeek does not show the IP options, IP ID or ECN bits here, so
# olen and pclass are '*' and only the df and ts1- quirks are reported.
redef record Conn::Info += {
	orig_syn: string &log &optional;
	resp_syn: string &log &optional;
};

redef record connection += {
	syn_head: table[bool] of string_vec &default=table();   # [ver:ttl:olen:mss:wsize,scale, quirks]
	syn_layout: table[bool] of string &default=table();     # option kinds in wire order
};

const tcp_option_names: table[count] of string = {
	[0] = "eol", [1] = "nop", [2] = "mss", [3] = "ws", [4] = "sok", [5] = "sack", [8] = "ts",
};

function write_syn(c: connection, is_orig: bool)
	{
	if ( ! c?$conn || is_orig !in c$syn_head || is_orig !in c$syn_layout )
		return;
	local h = c$syn_head[is_orig];
	local sig = fmt("%s:%s:%s:*", h[0], c$syn_layout[is_orig], h[1]);
	if ( is_orig && ! c$conn?$orig_syn )
		c$conn$orig_syn = sig;
	if ( ! is_orig && ! c$conn?$resp_syn )
		c$conn$resp_syn = sig;
	}

event connection_SYN_packet(c: connection, pkt: SYN_packet)
	{
	if ( pkt$is_orig in c$syn_head )
		return;
	local quirks: string_vec = vector();
	if ( pkt$DF )
		quirks += "df";
	if ( pkt?$TSval && pkt$TSval == 0 )
		quirks += "ts1-";
	c$syn_head[pkt$is_orig] = vector(
		fmt("%d:%d:*:%s:%d,%d", is_v4_addr(c$id$orig_h) ? 4 : 6, pkt$ttl,
		    pkt$MSS > 0 ? cat(pkt$MSS) : "*", pkt$win_size, pkt$win_scale < 0 ? 0 : pkt$win_scale),
		join_string_vec(quirks, ","));
	# A SYN with none of these options has none at all, so a later packet's options must not be used.
	if ( pkt$MSS == 0 && pkt$win_scale < 0 && ! pkt$SACK_OK && ! pkt?$TSval && pkt$is_orig !in c$syn_layout )
		c$syn_layout[pkt$is_orig] = "";
	write_syn(c, pkt$is_orig);
	}

event tcp_options(c: connection, is_orig: bool, options: TCP::OptionList)
	{
	# The first packet with options on each side is its SYN (or SYN-ACK).
	if ( is_orig in c$syn_layout )
		return;
	local names: string_vec = vector();
	local used = 0;
	for ( i in options )
		{
		used += options[i]$length;
		if ( options[i]$kind == 0 )
			{
			# p0f's eol+n: the padding after EOL up to the 4-byte option boundary.
			names += fmt("eol+%d", (4 - used % 4) % 4);
			break;
			}
		names += options[i]$kind in tcp_option_names ? tcp_option_names[options[i]$kind] : fmt("?%d", options[i]$kind);
		}
	c$syn_layout[is_orig] = join_string_vec(names, ",");
	write_syn(c, is_orig);
	}

# ARP (NotLine 4.1): every host states its own MAC and IPv4 address on the link, even a host
# that never opens a connection. Zeek writes no ARP log by default. One line per (MAC, IP)
# every 5 minutes is enough to bind the two and to keep a quiet host visible; the rest repeat it.
module ARP;

export {
	redef enum Log::ID += { LOG };

	type Info: record {
		ts: time &log;
		mac: string &log;          # sender hardware address
		ip: addr &log;             # sender protocol address (0.0.0.0 in an address probe)
		operation: string &log;    # request or reply
	};
}

global arp_seen: set[string, addr] &create_expire=5min;

event zeek_init()
	{
	Log::create_stream(ARP::LOG, Log::Stream($columns=Info, $path="arp"));
	}

function arp_write(operation: string, mac: string, ip: addr)
	{
	if ( [mac, ip] in arp_seen )
		return;
	add arp_seen[mac, ip];
	Log::write(ARP::LOG, Info($ts=network_time(), $mac=mac, $ip=ip, $operation=operation));
	}

event arp_request(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	arp_write("request", SHA, SPA);
	}

event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	arp_write("reply", SHA, SPA);
	}

# mDNS (NotLine 4.1): a host announces "<name>.local is at <address>" to port 5353. dns.log cannot
# carry this: an announcement has no question, so Zeek fills `query` from the first record (often
# the reverse PTR) and mixes every record's data in `answers`. Here each A/AAAA record keeps its own
# name. One line per (flow sender, name, address) every 5 minutes.
module MDNS;

export {
	redef enum Log::ID += { LOG };

	type Info: record {
		ts: time &log;
		uid: string &log;
		id: conn_id &log;
		name: string &log;
		address: addr &log;
	};
}

global mdns_seen: set[addr, string, addr] &create_expire=5min;

event zeek_init()
	{
	Log::create_stream(MDNS::LOG, Log::Stream($columns=Info, $path="mdns"));
	}

function mdns_write(c: connection, ans: dns_answer, a: addr)
	{
	if ( c$id$resp_p != 5353/udp || [c$id$orig_h, ans$query, a] in mdns_seen )
		return;
	add mdns_seen[c$id$orig_h, ans$query, a];
	Log::write(MDNS::LOG, Info($ts=network_time(), $uid=c$uid, $id=c$id, $name=ans$query, $address=a));
	}

event dns_A_reply(c: connection, msg: dns_msg, ans: dns_answer, a: addr)
	{
	mdns_write(c, ans, a);
	}

event dns_AAAA_reply(c: connection, msg: dns_msg, ans: dns_answer, a: addr)
	{
	mdns_write(c, ans, a);
	}

# SSDP (NotLine 4.1): a UPnP device multicasts NOTIFY to port 1900 with SERVER
# ("OS/version UPnP/x product/version"), USN (its uuid) and LOCATION (its description URL).
# Zeek has no SSDP analyzer, so the headers are read from the UDP payload as they are; Module 5
# interprets them. One line per (device, USN) every 5 minutes.
# shortcut: only NOTIFY is read; unicast M-SEARCH answers go to the searcher's port, add them if
# a network has devices that only answer searches.
module SSDP;

export {
	redef enum Log::ID += { LOG };

	type Info: record {
		ts: time &log;
		uid: string &log;
		id: conn_id &log;
		nts: string &log &optional;
		nt: string &log &optional;
		usn: string &log &optional;
		server: string &log &optional;
		location: string &log &optional;
	};
}

redef udp_content_delivery_ports_orig += { [1900/udp] = T };

global ssdp_seen: set[addr, string] &create_expire=5min;

event zeek_init()
	{
	Log::create_stream(SSDP::LOG, Log::Stream($columns=Info, $path="ssdp"));
	}

event udp_contents(u: connection, is_orig: bool, contents: string)
	{
	if ( ! is_orig || u$id$resp_p != 1900/udp || ! starts_with(contents, "NOTIFY ") )
		return;
	local headers: table[string] of string;
	for ( _, line in split_string(contents, /\r?\n/) )
		{
		local kv = split_string1(line, /:[ \t]*/);
		if ( |kv| == 2 )
			headers[to_lower(kv[0])] = kv[1];
		}
	local usn = "usn" in headers ? headers["usn"] : "";
	if ( [u$id$orig_h, usn] in ssdp_seen )
		return;
	add ssdp_seen[u$id$orig_h, usn];
	local rec = Info($ts=network_time(), $uid=u$uid, $id=u$id);
	if ( "nts" in headers ) rec$nts = headers["nts"];
	if ( "nt" in headers ) rec$nt = headers["nt"];
	if ( "usn" in headers ) rec$usn = headers["usn"];
	if ( "server" in headers ) rec$server = headers["server"];
	if ( "location" in headers ) rec$location = headers["location"];
	Log::write(SSDP::LOG, rec);
	}
