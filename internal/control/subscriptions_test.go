package control

import (
	"testing"
	"time"
)

func billingDate(s string) time.Time {
	t, e := time.ParseInLocation("2006-01-02 15:04", s, billingZone)
	if e != nil {
		panic(e)
	}
	return t
}
func TestRenewalConsumesCurrentRemainder(t *testing.T) {
	now := billingDate("2026-09-20 12:00")
	anchor := billingDate("2026-09-01 12:00")
	end := billingDate("2026-10-01 12:00")
	expires, next, e := purchasedDates(now, subscriptionState{Managed: true, Expires: &end, BillingAnchor: &anchor}, true, "monthly")
	want := billingDate("2026-10-20 12:00")
	if e != nil || !expires.Equal(want) || !next.Equal(want) {
		t.Fatal(expires, next, e)
	}
	now = billingDate("2026-01-20 12:00")
	end = billingDate("2027-01-01 12:00")
	anchor = billingDate("2026-01-01 12:00")
	expires, next, e = purchasedDates(now, subscriptionState{Managed: true, Expires: &end, BillingAnchor: &anchor}, true, "annual")
	if e != nil || !expires.Equal(billingDate("2027-12-20 12:00")) || !next.Equal(billingDate("2026-02-20 12:00")) {
		t.Fatal(expires, next, e)
	}
}

func TestRenewalPreservesAdminPermanentRecurringExpiry(t *testing.T) {
	now := billingDate("2026-09-20 12:00")
	anchor := billingDate("2026-09-01 12:00")
	expires, reset, e := purchasedDates(now, subscriptionState{Managed: true, BillingAnchor: &anchor}, true, "annual")
	if e != nil || expires != nil || reset == nil || !reset.Equal(billingDate("2026-10-20 12:00")) {
		t.Fatal("renewal changed permanent personal expiry", expires, reset, e)
	}
}
func TestBillingMonthEndsAndPermanentQuota(t *testing.T) {
	anchor := billingDate("2028-01-31 23:00")
	if got := addBillingMonths(anchor, 1); !got.Equal(billingDate("2028-02-29 23:00")) {
		t.Fatal(got)
	}
	if got := addBillingMonths(anchor, 2); !got.Equal(billingDate("2028-03-31 23:00")) {
		t.Fatal(got)
	}
	exp, next, e := purchasedDates(anchor, subscriptionState{}, false, "onetime")
	if e != nil || exp != nil || next != nil {
		t.Fatal("permanent quota unexpectedly scheduled", exp, next, e)
	}
	exp, next, e = purchasedDates(anchor, subscriptionState{}, false, "quarterly")
	if e != nil || !exp.Equal(billingDate("2028-04-30 23:00")) || !next.Equal(billingDate("2028-02-29 23:00")) {
		t.Fatal(exp, next, e)
	}
}

func TestRenewalIgnoresTrafficSchedule(t *testing.T) {
	anchor := billingDate("2026-01-01 12:00")
	end := billingDate("2027-01-01 12:00")
	now := billingDate("2026-02-10 12:00")
	want := billingDate("2027-01-13 12:00")
	early, normal, late := billingDate("2026-01-10 12:00"), billingDate("2026-03-01 12:00"), billingDate("2026-04-01 12:00")
	for _, reset := range []*time.Time{nil, &early, &normal, &late, &end} {
		for _, index := range []int{0, 1, 2, 3, 100} {
			sub := subscriptionState{Managed: true, BillingAnchor: &anchor, Expires: &end, NextReset: reset, ResetIndex: index, Epoch: int64(index)}
			got, next, err := purchasedDates(now, sub, true, "monthly")
			if err != nil || !got.Equal(want) || !next.Equal(billingDate("2026-03-10 12:00")) {
				t.Fatalf("reset=%v index=%d: expiry %v, next %v, err %v", reset, index, got, next, err)
			}
		}
	}
	// One-time purchases do not make a later monthly purchase permanent.
	got, _, err := purchasedDates(now, subscriptionState{Managed: true}, true, "monthly")
	if err != nil || got == nil || !got.Equal(addBillingMonths(now, 1)) {
		t.Fatal(got, err)
	}
}

func TestBillingAnniversaries(t *testing.T) {
	anchor := billingDate("2028-01-31 00:30")
	for _, tc := range []struct{ at, want string }{
		{"2028-02-29 00:29", "2028-02-29 00:30"},
		{"2028-02-29 00:30", "2028-03-31 00:30"},
		{"2028-03-01 00:10", "2028-03-31 00:30"},
		{"2028-12-31 00:30", "2029-01-31 00:30"},
		{"2029-02-28 00:30", "2029-03-31 00:30"},
	} {
		index := nextMonthlyIndex(anchor.UTC(), billingDate(tc.at).UTC())
		if got := addBillingMonths(anchor, index); !got.Equal(billingDate(tc.want)) {
			t.Errorf("%s: got %v want %s", tc.at, got, tc.want)
		}
	}
}
