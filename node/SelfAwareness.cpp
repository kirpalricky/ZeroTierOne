/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * (c) ZeroTier, Inc.
 * https://www.zerotier.com/
 */

#include "SelfAwareness.hpp"

#include "Constants.hpp"
#include "Node.hpp"
#include "Packet.hpp"
#include "Peer.hpp"
#include "RuntimeEnvironment.hpp"
#include "Switch.hpp"
#include "Topology.hpp"
#include "Trace.hpp"

#include <set>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

// Entry timeout -- make it fairly long since this is just to prevent stale buildup
#define ZT_SELFAWARENESS_ENTRY_TIMEOUT 600000

namespace ZeroTier {

// PROTOTYPE diagnostics (patch 984): why no port-window hint is produced. Logging only, rate limited to one line per 60 s per reason.
static void pwpWinLog(int64_t now, const char* why, long long sock, long long n, long long minP, long long maxP, long long width)
{
	static int64_t lastTs[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
	static const char* names[8] = { "few-samples", "no-sample-for-socket", "stale", "same-port", "too-wide", "", "", "" };
	int idx = -1;
	for (int i = 0; i < 5; ++i) {
		if (strcmp(names[i], why) == 0) {
			idx = i;
			break;
		}
	}
	if ((idx < 0) || ((now - lastTs[idx]) < 60000)) {
		return;
	}
	lastTs[idx] = now;
	FILE* lf = fopen("/tmp/zt-pwp.log", "a");
	if (lf) {
		fprintf(lf, "%lld WIN-NOHINT why=%s sock=%lld n=%lld min=%lld max=%lld width=%lld\n", (long long)now, why, sock, n, minP, maxP, width);
		fclose(lf);
	}
}

class _ResetWithinScope {
  public:
	_ResetWithinScope(void* tPtr, int64_t now, int inetAddressFamily, InetAddress::IpScope scope) : _now(now), _tPtr(tPtr), _family(inetAddressFamily), _scope(scope)
	{
	}

	inline void operator()(Topology& t, const SharedPtr<Peer>& p)
	{
		p->resetWithinScope(_tPtr, _scope, _family, _now);
	}

  private:
	uint64_t _now;
	void* _tPtr;
	int _family;
	InetAddress::IpScope _scope;
};

SelfAwareness::SelfAwareness(const RuntimeEnvironment* renv) : RR(renv), _phy(128)
{
}

void SelfAwareness::iam(void* tPtr, const Address& reporter, const int64_t receivedOnLocalSocket, const InetAddress& reporterPhysicalAddress, const InetAddress& myPhysicalAddress, bool trusted, int64_t now)
{
	const InetAddress::IpScope scope = myPhysicalAddress.ipScope();

	if ((scope != reporterPhysicalAddress.ipScope()) || (scope == InetAddress::IP_SCOPE_NONE) || (scope == InetAddress::IP_SCOPE_LOOPBACK) || (scope == InetAddress::IP_SCOPE_MULTICAST)) {
		return;
	}

	Mutex::Lock _l(_phy_m);
	PhySurfaceEntry& entry = _phy[PhySurfaceKey(reporter, receivedOnLocalSocket, reporterPhysicalAddress, scope)];

	// PROTOTYPE: remember each moment a trusted root reports a new or changed external IPv4 port
	if (trusted && (myPhysicalAddress.ss_family == AF_INET) && (scope == InetAddress::IP_SCOPE_GLOBAL)) {
		if ((entry.ts == 0) || (entry.mySurface.ss_family != AF_INET) || (entry.mySurface != myPhysicalAddress)) {
			PortSample& ps = _samples[_sampleCount % 24];
			++_sampleCount;
			ps.ts = now;
			ps.sock = receivedOnLocalSocket;
			memcpy(&ps.ip, myPhysicalAddress.rawIpData(), 4);
			ps.port = myPhysicalAddress.port();
		}
	}

	if ((trusted) && ((now - entry.ts) < ZT_SELFAWARENESS_ENTRY_TIMEOUT) && (! entry.mySurface.ipsEqual(myPhysicalAddress))) {
		// Changes to external surface reported by trusted peers causes path reset in this scope
		RR->t->resettingPathsInScope(tPtr, reporter, reporterPhysicalAddress, myPhysicalAddress, scope);

		entry.mySurface = myPhysicalAddress;
		entry.ts = now;
		entry.trusted = trusted;

		// Erase all entries in this scope that were not reported from this remote address to prevent 'thrashing'
		// due to multiple reports of endpoint change.
		// Don't use 'entry' after this since hash table gets modified.
		{
			Hashtable<PhySurfaceKey, PhySurfaceEntry>::Iterator i(_phy);
			PhySurfaceKey* k = (PhySurfaceKey*)0;
			PhySurfaceEntry* e = (PhySurfaceEntry*)0;
			while (i.next(k, e)) {
				if ((k->reporterPhysicalAddress != reporterPhysicalAddress) && (k->scope == scope)) {
					_phy.erase(*k);
				}
			}
		}

		// Reset all paths within this scope and address family
		_ResetWithinScope rset(tPtr, now, myPhysicalAddress.ss_family, (InetAddress::IpScope)scope);
		RR->topology->eachPeer<_ResetWithinScope&>(rset);
	}
	else {
		// Otherwise just update DB to use to determine external surface info
		entry.mySurface = myPhysicalAddress;
		entry.ts = now;
		entry.trusted = trusted;
	}
}

bool SelfAwareness::estimatePortWindow(int64_t now, int64_t localSocket, unsigned int* lo, unsigned int* hi, uint32_t* ipOut)
{
	Mutex::Lock _l(_phy_m);
	const unsigned int total = (_sampleCount < 24) ? _sampleCount : 24;
	if (total < 2) {
		pwpWinLog(now, "few-samples", (long long)localSocket, total, 0, 0, 0);
		return false;
	}
	// current external IP = the IP of the newest sample
	int64_t newest = 0;
	uint32_t ip = 0;
	for (unsigned int i = 0; i < total; ++i) {
		if ((_samples[i].sock == localSocket) && (_samples[i].ts >= newest)) {
			newest = _samples[i].ts;
			ip = _samples[i].ip;
		}
	}
	if (newest == 0) {
		pwpWinLog(now, "no-sample-for-socket", (long long)localSocket, total, 0, 0, 0);
		return false;
	}
	if ((now - newest) > 1800000) {
		pwpWinLog(now, "stale", (long long)localSocket, total, 0, 0, (long long)((now - newest) / 1000));
		return false;
	}
	unsigned int n = 0, minP = 65535, maxP = 0;
	for (unsigned int i = 0; i < total; ++i) {
		if ((_samples[i].sock == localSocket) && (_samples[i].ip == ip) && ((now - _samples[i].ts) <= 1800000)) {
			++n;
			if (_samples[i].port < minP) {
				minP = _samples[i].port;
			}
			if (_samples[i].port > maxP) {
				maxP = _samples[i].port;
			}
		}
	}
	if ((n < 2) || (minP == maxP)) {
		pwpWinLog(now, (n < 2) ? "few-samples" : "same-port", (long long)localSocket, n, minP, maxP, 0);
		return false;	 // too few reports, or every root saw the same port: one mapping, nothing to predict
	}
	const int64_t growth = (int64_t)(150 * ((now - newest) + 300000)) / 60000;
	int64_t l = (int64_t)minP - 1500;
	int64_t h = (int64_t)maxP + 1000 + growth;
	if (l < 1024) {
		l = 1024;
	}
	if (h > 65535) {
		h = 65535;
	}
	if ((h < l) || ((h - l + 1) > ZT_PWP_MAX_WINDOW)) {
		pwpWinLog(now, "too-wide", (long long)localSocket, n, minP, maxP, (long long)(h - l + 1));
		return false;
	}
	*lo = (unsigned int)l;
	*hi = (unsigned int)h;
	*ipOut = ip;
	return true;
}

bool SelfAwareness::lastSurface(int64_t localSocket, uint32_t* ip, unsigned int* port, int64_t* ts)
{
	Mutex::Lock _l(_phy_m);
	const unsigned int total = (_sampleCount < 24) ? _sampleCount : 24;
	int64_t newest = 0;
	bool found = false;
	for (unsigned int i = 0; i < total; ++i) {
		if ((_samples[i].sock == localSocket) && (_samples[i].ts >= newest)) {
			newest = _samples[i].ts;
			*ip = _samples[i].ip;
			*port = _samples[i].port;
			*ts = _samples[i].ts;
			found = true;
		}
	}
	return found;
}

unsigned int SelfAwareness::candidateSockets(int64_t first, int64_t* out, unsigned int max)
{
	Mutex::Lock _l(_phy_m);
	const unsigned int total = (_sampleCount < 24) ? _sampleCount : 24;
	unsigned int n = 0;
	if ((! max) || (! total)) {
		return 0;
	}
	// current external IP = the IP of the newest sample; only sockets reported at that IP can be what a peer is aiming at
	int64_t newest = 0;
	uint32_t ip = 0;
	for (unsigned int i = 0; i < total; ++i) {
		if (_samples[i].ts >= newest) {
			newest = _samples[i].ts;
			ip = _samples[i].ip;
		}
	}
	if (first != -1) {
		out[n++] = first;
	}
	// newest sample first, so that if there are more sockets than slots the most recently active ones are kept
	for (unsigned int k = 0; (k < total) && (n < max); ++k) {
		int64_t bestTs = -1;
		unsigned int best = 0;
		for (unsigned int i = 0; i < total; ++i) {
			if ((_samples[i].ip != ip) || (_samples[i].ts <= bestTs)) {
				continue;
			}
			bool seen = false;
			for (unsigned int j = 0; j < n; ++j) {
				if (out[j] == _samples[i].sock) {
					seen = true;
					break;
				}
			}
			if (! seen) {
				bestTs = _samples[i].ts;
				best = i;
			}
		}
		if (bestTs < 0) {
			break;
		}
		out[n++] = _samples[best].sock;
	}
	return n;
}

std::vector<InetAddress> SelfAwareness::whoami()
{
	std::vector<InetAddress> surfaceAddresses;
	Mutex::Lock _l(_phy_m);
	Hashtable<PhySurfaceKey, PhySurfaceEntry>::Iterator i(_phy);
	PhySurfaceKey* k = (PhySurfaceKey*)0;
	PhySurfaceEntry* e = (PhySurfaceEntry*)0;
	while (i.next(k, e)) {
		if (std::find(surfaceAddresses.begin(), surfaceAddresses.end(), e->mySurface) == surfaceAddresses.end()) {
			surfaceAddresses.push_back(e->mySurface);
		}
	}
	return surfaceAddresses;
}

void SelfAwareness::clean(int64_t now)
{
	Mutex::Lock _l(_phy_m);
	Hashtable<PhySurfaceKey, PhySurfaceEntry>::Iterator i(_phy);
	PhySurfaceKey* k = (PhySurfaceKey*)0;
	PhySurfaceEntry* e = (PhySurfaceEntry*)0;
	while (i.next(k, e)) {
		if ((now - e->ts) >= ZT_SELFAWARENESS_ENTRY_TIMEOUT) {
			_phy.erase(*k);
		}
	}
}

}	// namespace ZeroTier
