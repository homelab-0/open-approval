package workload_test

import (
	"testing"
	"time"

	"github.com/homelab-0/open-approval/internal/clock"
	"github.com/homelab-0/open-approval/internal/testsupport/spiffetest"
)

// Keep the same HTTP pool when either side rotates. The first connection
// was opened with the original certificate, even after both sources renew.
func pooledRenewal(t *testing.T, active bool) {
	t.Helper()
	for _, expiring := range []string{"gate", "workload"} {
		t.Run(expiring, func(t *testing.T) {
			now := clock.NewFake(time.Now())
			ca := spiffetest.NewCA(t)
			long, short := now.Now().Add(time.Hour), now.Now().Add(time.Minute)
			gateExpiry, agentExpiry := long, long
			if expiring == "gate" {
				gateExpiry = short
			} else {
				agentExpiry = short
			}
			gateSocket := spiffetest.Start(t, ca.Issue(t, gateID, gateExpiry))
			agentSocket := spiffetest.Start(t, ca.Issue(t, agentID, agentExpiry))
			gate := source(t, gateSocket, now, gateID, agentID)
			agent := source(t, agentSocket, now, agentID, gateID)
			url := server(t, gate)
			c := connect(t, agent, gateID)
			request(t, c, url, false, 200)
			gateSocket.Publish(ca.Issue(t, gateID, long))
			agentSocket.Publish(ca.Issue(t, agentID, long))
			if active {
				// Regular traffic retires the connection before expiry.
				now.Advance(55 * time.Second)
				request(t, c, url, true, 200)
			}
			now.Advance(2 * time.Minute)
			eventually(t, func() bool { return gate.Ready() && agent.Ready() })
			if !active {
				// An idle connection missed the early close. Refuse the call
				// without forcing the client to abandon its pool.
				request(t, c, url, true, 403)
			}
			request(t, c, url, false, 200)
			request(t, c, url, true, 200)
		})
	}
}

func TestRenewalDoesNotExtendOldConnections(t *testing.T) {
	pooledRenewal(t, false)
}

func TestPooledClientRecoversAfterRenewal(t *testing.T) {
	pooledRenewal(t, true)
}
