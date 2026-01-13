package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"doqrecursor/pkg/recursive"
	"doqrecursor/pkg/util"
	"github.com/miekg/dns"
)

func main() {
	addr := "127.0.0.1:5300"
	engine := recursive.NewEngine()

	dns.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		handleClient(engine, w, r)
	})

	server := &dns.Server{Addr: addr, Net: "udp"}
	util.Info("listening on %s", addr)
	go func() {
		if err := server.ListenAndServe(); err != nil {
			util.Error("server failed: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	util.Info("shutting down resolver")
	_ = server.Shutdown()
	engine.Shutdown()
}

func handleClient(engine *recursive.Engine, w dns.ResponseWriter, req *dns.Msg) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	src := w.RemoteAddr()
	if src != nil && len(req.Question) > 0 {
		question := req.Question[0]
		util.Info("received query from %s -> %s %s/%s", src.String(), question.Name, classLabel(question.Qclass), typeLabel(question.Qtype))
	}

	resp, err := engine.Resolve(ctx, req)
	if err != nil {
		util.Error("resolver error: %v", err)
		resp = new(dns.Msg)
		resp.SetRcode(req, dns.RcodeServerFailure)
	}

	resp.Id = req.Id
	resp.RecursionAvailable = true
	resp.RecursionDesired = req.RecursionDesired

	if err := w.WriteMsg(resp); err != nil {
		util.Error("failed to write response: %v", err)
	}

	doq, do53 := engine.SnapshotStats()
	total := doq + do53
	percent := 0.0
	if total > 0 {
		percent = float64(doq) / float64(total) * 100
	}
	util.Info("transport usage DoQ=%d Do53=%d (%.2f%% DoQ)", doq, do53, percent)
}

func typeLabel(q uint16) string {
	if label, ok := dns.TypeToString[q]; ok {
		return label
	}
	return fmt.Sprintf("TYPE%d", q)
}

func classLabel(c uint16) string {
	if label, ok := dns.ClassToString[c]; ok {
		return label
	}
	return fmt.Sprintf("CLASS%d", c)
}
