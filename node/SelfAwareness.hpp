/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * (c) ZeroTier, Inc.
 * https://www.zerotier.com/
 */

#ifndef ZT_SELFAWARENESS_HPP
#define ZT_SELFAWARENESS_HPP

#include "Address.hpp"
#include "Constants.hpp"
#include "Hashtable.hpp"
#include "InetAddress.hpp"
#include "Mutex.hpp"

namespace ZeroTier {

class RuntimeEnvironment;

/**
 * Tracks changes to this peer's real world addresses
 */
class SelfAwareness {
  public:
	SelfAwareness(const RuntimeEnvironment* renv);

	/**
	 * Called when a trusted remote peer informs us of our external network address
	 *
	 * @param reporter ZeroTier address of reporting peer
	 * @param receivedOnLocalAddress Local address on which report was received
	 * @param reporterPhysicalAddress Physical address that reporting peer seems to have
	 * @param myPhysicalAddress Physical address that peer says we have
	 * @param trusted True if this peer is trusted as an authority to inform us of external address changes
	 * @param now Current time
	 */
	void iam(void* tPtr, const Address& reporter, const int64_t receivedOnLocalSocket, const InetAddress& reporterPhysicalAddress, const InetAddress& myPhysicalAddress, bool trusted, int64_t now);

	/**
	 * Return all known external surface addresses reported by peers
	 *
	 * @return A vector of InetAddress(es)
	 */
	std::vector<InetAddress> whoami();

	/**
	 * PROTOTYPE: estimate the range of external UDP ports this node's NAT is currently handing out
	 *
	 * Uses the surface ports that trusted reporters (roots) saw for ONE local socket in the last 30 minutes at the current external
	 * IPv4 address: [lowest - 1500, highest + 1000 + growth], where growth = 150 ports/min over the age of the newest sample plus
	 * 5 minutes. If every report for that socket names the same port the NAT keeps one mapping for it (endpoint independent) and
	 * there is nothing to predict.
	 *
	 * @param localSocket The socket the window is wanted for (the one used toward the peer)
	 * @param ip Set to the external IPv4 address (4 raw bytes, network order) the window applies to
	 * @return False if there are fewer than 2 samples for that socket, all of them name the same port, or the window would be
	 *         wider than ZT_PWP_MAX_WINDOW
	 */
	bool estimatePortWindow(int64_t now, int64_t localSocket, unsigned int* lo, unsigned int* hi, uint32_t* ip);

	/**
	 * PROTOTYPE diagnostics: newest external IPv4 port a trusted root reported for one local socket
	 *
	 * @return False if no sample exists for that socket
	 */
	bool lastSurface(int64_t localSocket, uint32_t* ip, unsigned int* port, int64_t* ts);

	/**
	 * PROTOTYPE (patch 985): the local sockets a trusted root has reported an external IPv4 port for, at the current external IP
	 *
	 * The peer may be aiming at any of them (2026-12-05: the sweep went out of the RENDEZVOUS socket, the peer was aiming at three others).
	 *
	 * @param first Socket to list first (the one the RENDEZVOUS arrived on), or -1
	 * @param out Receives up to max distinct socket ids
	 * @return Number of ids written
	 */
	unsigned int candidateSockets(int64_t first, int64_t* out, unsigned int max);

	/**
	 * Clean up database periodically
	 *
	 * @param now Current time
	 */
	void clean(int64_t now);

  private:
	struct PhySurfaceKey {
		Address reporter;
		int64_t receivedOnLocalSocket;
		InetAddress reporterPhysicalAddress;
		InetAddress::IpScope scope;

		PhySurfaceKey() : reporter(), scope(InetAddress::IP_SCOPE_NONE)
		{
		}
		PhySurfaceKey(const Address& r, const int64_t rol, const InetAddress& ra, InetAddress::IpScope s) : reporter(r), receivedOnLocalSocket(rol), reporterPhysicalAddress(ra), scope(s)
		{
		}

		inline unsigned long hashCode() const
		{
			return ((unsigned long)reporter.toInt() + (unsigned long)scope);
		}
		inline bool operator==(const PhySurfaceKey& k) const
		{
			return ((reporter == k.reporter) && (receivedOnLocalSocket == k.receivedOnLocalSocket) && (reporterPhysicalAddress == k.reporterPhysicalAddress) && (scope == k.scope));
		}
	};
	struct PhySurfaceEntry {
		InetAddress mySurface;
		uint64_t ts;
		bool trusted;

		PhySurfaceEntry() : mySurface(), ts(0), trusted(false)
		{
		}
		PhySurfaceEntry(const InetAddress& a, const uint64_t t) : mySurface(a), ts(t), trusted(false)
		{
		}
	};

	const RuntimeEnvironment* RR;

	Hashtable<PhySurfaceKey, PhySurfaceEntry> _phy;
	Mutex _phy_m;

	struct PortSample {
		int64_t ts;
		int64_t sock;
		uint32_t ip;
		unsigned int port;
	};
	PortSample _samples[24];
	unsigned int _sampleCount = 0;   // total recorded; the ring position is _sampleCount % 24
};

}	// namespace ZeroTier

#endif
