package control

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Pointers preserve settings on older clients that omit these fields.
type NodeAdmission struct {
	Maintenance   *bool   `json:"maintenance,omitempty"`
	ReservedPorts *string `json:"reserved_ports,omitempty"`
	SourceIP      *string `json:"source_ip,omitempty"`
}

func portRanges(s string) (string, error) {
	invalid := errors.New("保留端口须为 1–65535 的端口或范围，例如 8080,9000-9099")
	if len(s) > 4096 {
		return "", invalid
	}
	var ranges []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(",， \r\t\n", r) }) {
		left, right, has := strings.Cut(part, "-")
		if !has {
			right = left
		}
		lo, e1 := strconv.ParseUint(left, 10, 16)
		hi, e2 := strconv.ParseUint(right, 10, 16)
		if e1 != nil || e2 != nil || lo == 0 || hi < lo {
			return "", invalid
		}
		ranges = append(ranges, "["+left+","+right+"]")
	}
	return "{" + strings.Join(ranges, ",") + "}", nil
}

func (a NodeAdmission) save(ctx context.Context, tx pgx.Tx, id int64) error {
	var ranges *string
	if a.ReservedPorts != nil {
		v, err := portRanges(*a.ReservedPorts)
		if err != nil {
			return err
		}
		ranges = &v
	}
	if a.SourceIP != nil {
		ip := strings.TrimSpace(*a.SourceIP)
		if ip != "" {
			addr, err := netip.ParseAddr(ip)
			if err != nil || addr.Zone() != "" || addr.Unmap().IsUnspecified() || addr.Unmap().IsMulticast() || addr.Unmap().IsLinkLocalUnicast() || addr.Unmap().String() == "255.255.255.255" {
				return errors.New("出口源 IP 须为本机有效的单播 IPv4 或 IPv6 地址")
			}
			ip = addr.Unmap().String()
		}
		a.SourceIP = &ip
	}
	_, err := tx.Exec(ctx, `UPDATE nodes SET
 maintenance_revision=CASE WHEN $2::boolean IS FALSE THEN 0 WHEN $2 AND maintenance_revision=0 THEN (SELECT value+1 FROM revision WHERE id=1) ELSE maintenance_revision END,
 reserved_ports=COALESCE($3,reserved_ports),reserved_ranges=COALESCE($4::text::int4multirange,reserved_ranges),
 source_ip=COALESCE($5,source_ip) WHERE id=$1`, id, a.Maintenance, a.ReservedPorts, ranges, a.SourceIP)
	return err
}
