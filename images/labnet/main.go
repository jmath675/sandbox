// labnet is the audit lab's network helper. Standard library only, so building
// it needs no downloads.
//
//	labnet sinkhole      fake internet: DNS, TLS and TCP/UDP on every port
//	labnet capture DIR   write one pcap per pod interface (runs on the node)
//	labnet probe ...     isolation self-test (runs in the sandbox)
//	labnet sleep         keep a container alive so it can be driven by exec
package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: labnet sinkhole|capture DIR|probe TARGET...|sleep")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "sinkhole":
		err = sinkhole()
	case "capture":
		if len(os.Args) != 3 {
			err = fmt.Errorf("capture needs an output directory")
		} else {
			err = capture(os.Args[2])
		}
	case "probe":
		probe(os.Args[2:])
	case "sleep":
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
		<-c
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "labnet:", err)
		os.Exit(1)
	}
}
