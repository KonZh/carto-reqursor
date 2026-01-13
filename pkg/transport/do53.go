package transport

import (
	"context"
	"net"
	"time"

	"github.com/miekg/dns"
)

type Do53Client struct {
	client *dns.Client
}

func NewDo53Client(timeout time.Duration) *Do53Client {
	return &Do53Client{
		client: &dns.Client{
			Net:     "udp",
			Timeout: timeout,
		},
	}
}

func (c *Do53Client) Query(ctx context.Context, ip net.IP, msg *dns.Msg) (*dns.Msg, error) {
	question := msg.Copy()
	question.Id = dns.Id()
	addr := net.JoinHostPort(ip.String(), "53")
	resp, _, err := c.client.ExchangeContext(ctx, question, addr)
	return resp, err
}
