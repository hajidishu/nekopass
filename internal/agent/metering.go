package agent

import (
	"net"

	"github.com/nekopass/nekopass/internal/billing"
	pb "github.com/nekopass/nekopass/internal/protocol"
)

type billedConn struct {
	net.Conn
	rate         int64
	billingRoute int64
}

func (c *billedConn) CloseWrite() error {
	if v, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return nil
}
func ruleRate(r *pb.Rule) int64 {
	if !r.GetMeteringConfigured() {
		return billing.Scale
	}
	return r.TrafficRate
}
func connectionRate(c net.Conn, r *pb.Rule) int64 {
	if v, ok := c.(*billedConn); ok {
		return v.rate
	}
	return ruleRate(r)
}

func connectionBillingRoute(c net.Conn, r *pb.Rule) int64 {
	if v, ok := c.(*billedConn); ok {
		return v.billingRoute
	}
	return r.BillingRouteId
}
