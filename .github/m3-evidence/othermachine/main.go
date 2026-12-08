// Command othermachine stands in for the second machine of the tunnel in
// the evidence of M3, on one machine (temporary: it goes away with the
// workflow of the evidence).
//
// It is a hub made of the transport of tuntap, with an adapter in memory
// and not one of Wintun. The service under test is the client, with its
// real adapter, and the two talk over UDP on 127.0.0.1, as two machines
// do.
//
// othermachine answers every echo request that comes out of its adapter,
// as the system of a machine does. And it sends one to the client once a
// second, and says in the file of -out what came back of each, on a line:
//
//	PING <number> reply
//	PING <number> none
//
// On stdout it says "READY <its public key>" once it listens. The private
// key is printed nowhere.
package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/transport"
	"github.com/skycoin/tuntap/internal/transport/wg"
)

const (
	echoRequest = 8
	echoReply   = 0
	protoICMP   = 1
	headerLen   = 20 // of IPv4, without options
	messageLen  = 8  // of an echo request and of an echo reply, without what they carry
	pingID      = 0x4d33
)

func main() {
	log.SetFlags(0)
	port := flag.Uint("port", 51820, "the UDP port to listen on")
	client := flag.String("client", "", "the public key of the client, 64 hex characters")
	clientAddress := flag.String("client-address", "10.10.0.2",
		"the address of the client in the tunnel")
	address := flag.String("address", "10.10.0.1",
		"the address of this machine in the tunnel")
	out := flag.String("out", "", "the file that says what came back of each ping")
	flag.Parse()
	err := run(uint16(*port), *client, *clientAddress, *address, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "othermachine:", err)
		os.Exit(1)
	}
}

func run(port uint16, client, clientAddress, address, out string) error {
	clientKey, err := key.ParseAny(client)
	if err != nil {
		return fmt.Errorf("the public key of the client: %w", err)
	}
	clientAddr, err := netip.ParseAddr(clientAddress)
	if err != nil {
		return fmt.Errorf("the address of the client: %w", err)
	}
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return fmt.Errorf("the address of this machine: %w", err)
	}
	if out == "" {
		return fmt.Errorf("-out is needed: the file that says what came back")
	}
	private, err := key.Generate()
	if err != nil {
		return err
	}
	defer private.Clear()
	tr, err := wg.New(wg.Options{PrivateKey: private, Port: port, Logf: log.Printf})
	if err != nil {
		return err
	}
	defer tr.Close()
	adapter := tuntest.NewChannelTUN()
	if err := tr.Start(adapter.TUN()); err != nil {
		return err
	}
	// The client is the one peer, as the engine makes a peer of a hub:
	// reached by its key, for its one address.
	if err := tr.SetPeers(context.Background(), []transport.Peer{{
		PublicKey: clientKey.String(), Address: clientAddr,
		AllowedIPs: []netip.Prefix{netip.PrefixFrom(clientAddr, clientAddr.BitLen())},
	}}); err != nil {
		return fmt.Errorf("making the client a peer: %w", err)
	}
	fmt.Printf("READY %s\n", private.Public())

	f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	// replies says the identifier of each echo reply that came out of the
	// tunnel, and done ends the goroutine that reads the adapter.
	replies := make(chan uint16, 8)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			var pkt []byte
			select {
			case <-done:
				return
			case pkt = <-adapter.Inbound:
			}
			if reply := answer(pkt); reply != nil {
				select {
				case adapter.Outbound <- reply:
				case <-done:
					return
				}
				continue
			}
			if isReply(pkt) {
				select {
				case replies <- binary.BigEndian.Uint16(pkt[headerLen+4:]):
				default:
				}
			}
		}
	}()

	// One ping a second, whether the last was answered or not.
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for seq := uint16(1); ; seq++ {
		select {
		case <-ticker.C:
		case <-done:
			return nil
		}
		select {
		case adapter.Outbound <- echo(clientAddr, addr, pingID, seq):
		case <-done:
			return nil
		}
		got := "none"
		timer := time.NewTimer(time.Second)
	wait:
		for {
			select {
			case id := <-replies:
				if id == pingID {
					got = "reply"
					break wait
				}
			case <-timer.C:
				break wait
			case <-done:
				timer.Stop()
				return nil
			}
		}
		timer.Stop()
		if _, err := fmt.Fprintf(f, "PING %d %s\n", seq, got); err != nil {
			return err
		}
	}
}

// echo is an echo request of ICMP from src to dst, with id as the
// identifier of the message and seq as its sequence number.
func echo(dst, src netip.Addr, id, seq uint16) []byte {
	pkt := make([]byte, headerLen+messageLen)
	pkt[0] = 4<<4 | headerLen/4
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = protoICMP
	copy(pkt[12:], src.AsSlice())
	copy(pkt[16:], dst.AsSlice())
	pkt[headerLen] = echoRequest
	binary.BigEndian.PutUint16(pkt[headerLen+4:], id)
	binary.BigEndian.PutUint16(pkt[headerLen+6:], seq)
	binary.BigEndian.PutUint16(pkt[headerLen+2:], sum(pkt[headerLen:]))
	binary.BigEndian.PutUint16(pkt[10:], sum(pkt[:headerLen]))
	return pkt
}

// answer is the echo reply to pkt, and nil when pkt is no echo request:
// the addresses change places and the type is "echo reply". The rest stays
// as it is, as the system of a machine keeps it of its own pings.
func answer(pkt []byte) []byte {
	if len(pkt) < headerLen+messageLen || pkt[0]>>4 != 4 ||
		pkt[0]&0xf < 5 || pkt[9] != protoICMP || pkt[headerLen] != echoRequest {
		return nil
	}
	reply := slices.Clone(pkt)
	copy(reply[12:16], pkt[16:20])
	copy(reply[16:20], pkt[12:16])
	binary.BigEndian.PutUint16(reply[10:], 0)
	binary.BigEndian.PutUint16(reply[10:], sum(reply[:headerLen]))
	reply[headerLen] = echoReply
	binary.BigEndian.PutUint16(reply[headerLen+2:], 0)
	binary.BigEndian.PutUint16(reply[headerLen+2:], sum(reply[headerLen:]))
	return reply
}

// isReply says whether pkt is the echo reply of one of our pings.
func isReply(pkt []byte) bool {
	return len(pkt) >= headerLen+messageLen && pkt[0]>>4 == 4 &&
		pkt[9] == protoICMP && pkt[headerLen] == echoReply &&
		binary.BigEndian.Uint16(pkt[headerLen+4:]) == pingID
}

// sum is the checksum of the internet (RFC 1071) over b.
func sum(b []byte) uint16 {
	var s uint32
	for i := 0; i < len(b); i += 2 {
		if i+1 == len(b) {
			s += uint32(b[i]) << 8
			break
		}
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s > 0xffff {
		s = (s >> 16) + (s & 0xffff)
	}
	return ^uint16(s)
}
