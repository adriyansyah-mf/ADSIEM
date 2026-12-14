package firewall

import (
	"fmt"
	"net/netip"
)

// WFP pieces of the lateral movement block (FWP_UINT8 / FWP_UINT16 values,
// the permit action, the protocol and local port conditions).
const (
	fwpUint8        = 1
	fwpUint16       = 2
	fwpActionPermit = 0x2 | 0x1000 // FWP_ACTION_PERMIT | FWP_ACTION_FLAG_TERMINATING
	ipProtoTCP      = 6

	// within the sublayer the heavier filter wins: an allowed address's
	// permit over the block of the ports
	lateralBlockWeight  = 1
	lateralPermitWeight = 10
)

var (
	// FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL
	conditionIPLocalPort = wfpGUID{0x0c1ba1af, 0x5765, 0x453f, [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}}
	conditionIPProtocol  = wfpGUID{0x3971ef2b, 0x623e, 0x4f9a, [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
)

// wfpLateralFilter is one filter of the block: on an inbound (receive /
// accept) layer, TCP to one of the ports, and for a permit from one network.
type wfpLateralFilter struct {
	Layer  wfpGUID
	Permit bool
	Conds  []fwpmFilterCondition0
	Name   string
	// keep what the conditions point to alive
	V4 *fwpV4AddrAndMask
	V6 *fwpV6AddrAndMask
}

// wfpLateralFilters: per address family a block filter on the ports, and a
// permit filter per allowed network (conditions on different fields are
// ANDed, on the same field ORed: TCP and (port a or port b) and network).
func wfpLateralFilters(ports []uint16, v4, v6 []string) ([]wfpLateralFilter, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	base := func() []fwpmFilterCondition0 {
		c := []fwpmFilterCondition0{{FieldKey: conditionIPProtocol, MatchType: fwpMatchEqual,
			Value: fwpValue0{Type: fwpUint8, Value: ipProtoTCP}}}
		for _, p := range ports {
			c = append(c, fwpmFilterCondition0{FieldKey: conditionIPLocalPort, MatchType: fwpMatchEqual,
				Value: fwpValue0{Type: fwpUint16, Value: uintptr(p)}})
		}
		return c
	}
	pl := portList(ports)
	out := []wfpLateralFilter{
		{Layer: layerALEAuthRecvAcceptV4, Conds: base(), Name: "SIEM lateral block v4 " + pl},
		{Layer: layerALEAuthRecvAcceptV6, Conds: base(), Name: "SIEM lateral block v6 " + pl},
	}
	for _, c := range append(append([]string{}, v4...), v6...) {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("wfp: %q: %w", c, err)
		}
		p = p.Masked()
		f := wfpLateralFilter{Permit: true, Conds: base(), Name: "SIEM lateral allow " + p.String()}
		cond := fwpmFilterCondition0{FieldKey: conditionIPRemoteAddress, MatchType: fwpMatchEqual}
		if p.Addr().Is4() {
			b := p.Addr().As4()
			f.V4 = &fwpV4AddrAndMask{Addr: uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]),
				Mask: v4Mask(p.Bits())}
			f.Layer = layerALEAuthRecvAcceptV4
		} else {
			f.V6 = &fwpV6AddrAndMask{Addr: p.Addr().As16(), PrefixLength: uint8(p.Bits())}
			f.Layer = layerALEAuthRecvAcceptV6
		}
		f.Conds = append(f.Conds, cond)
		out = append(out, f)
	}
	return out, nil
}
