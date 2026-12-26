package iprecovery

import "testing"

func TestIPv6SlotConfiguration(t *testing.T) {
	cfg := config6()
	for _, bad := range [][]int{{}, {0}, {1, 1}, {-1}, {65536}} {
		cfg.IPv6Ordinals = bad
		if cfg.Normalize() == nil {
			t.Fatal("invalid tags accepted", bad)
		}
	}
	cfg.IPv6Ordinals = []int{2, 1, 4}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	var b SlotBook
	if err := b.Configure(Config{}, cfg); err != nil {
		t.Fatal(err)
	}
	if err := b.Bind(Instance{ID: "i-1"}, []string{old6, next6}, cfg, 1); err != nil {
		t.Fatal(err)
	}
	if b.Slots[2].Current != next6 || b.Slots[1].Current != old6 || b.Slots[4].State != "error" {
		t.Fatal(b)
	}
	v := b.Slots[1]
	v.Phase = "assign"
	b.Slots[1] = v
	if !b.Busy(2) || b.Busy(1) {
		t.Fatal("parallel cloud operation allowed")
	}
	v.Phase = ""
	b.Slots[1] = v
	if err := b.Bind(Instance{ID: "i-2"}, []string{next6, old6}, cfg, 10); err != nil || b.Slots[2].Current != old6 || b.Slots[1].Current != next6 {
		t.Fatal("replacement did not rebind", b, err)
	}
}
