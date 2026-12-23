//go:build linux

// Command faultgen misbehaves on purpose, for the end-to-end test.
package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

func main() {
	n := flag.Int("n", 1, "how much: threads, megabytes or file descriptors, depending on the fault")
	dir := flag.String("dir", "", "directory to write in")
	marker := flag.String("marker", "", "leakfd: leak only if this file does not exist yet, so a restart helps")
	flag.Parse()
	faults := map[string]func(int, string, string) error{
		"spin": spin, "memory": memory, "leakfd": leakFDs, "noaccept": noAccept, "logs": logs, "write": write,
	}
	f, ok := faults[flag.Arg(0)]
	if !ok {
		fmt.Fprintln(os.Stderr, "usage: faultgen [flags] spin|memory|leakfd|noaccept|logs|write")
		os.Exit(2)
	}
	if err := f(*n, *dir, *marker); err != nil {
		fmt.Fprintln(os.Stderr, "faultgen:", err)
		os.Exit(1)
	}
	select {}
}

func spin(n int, _, _ string) error {
	runtime.GOMAXPROCS(n)
	burn := func() {
		for {
			sha256.Sum256(nil)
		}
	}
	for range n - 1 {
		go burn()
	}
	burn()
	return nil
}

func memory(mb int, _, _ string) error {
	var hold [][]byte
	for range mb {
		b := make([]byte, 1<<20)
		for i := 0; i < len(b); i += 4096 {
			b[i] = 1
		}
		hold = append(hold, b)
	}
	// Keep touching it, so the kernel cannot consider any of it idle.
	for i := 0; ; i++ {
		hold[i%len(hold)][0]++
	}
}

func leakFDs(n int, _, marker string) error {
	if _, err := os.Stat(marker); err == nil {
		return nil
	}
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		return err
	}
	var leaked []*os.File
	for range n {
		f, err := os.Open("/dev/null")
		if err != nil {
			return err
		}
		leaked = append(leaked, f)
	}
	time.Sleep(time.Hour)
	runtime.KeepAlive(leaked)
	return nil
}

// noAccept listens with a tiny backlog, never accepts, and connects to itself.
func noAccept(n int, _, _ string) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: 18999, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return err
	}
	if err := syscall.Listen(fd, 1); err != nil {
		return err
	}
	for range n {
		go net.DialTimeout("tcp", "127.0.0.1:18999", 10*time.Second)
	}
	return nil
}

func logs(mb int, dir, _ string) error {
	buf := make([]byte, 1<<20)
	for i := range mb / 10 {
		f, err := os.Create(filepath.Join(dir, fmt.Sprintf("app.log.%d", i)))
		if err != nil {
			return err
		}
		for range 10 {
			if _, err := f.Write(buf); err != nil {
				break // the disk is full, which is the point
			}
		}
		f.Close()
	}
	return nil
}

func write(mb int, dir, _ string) error {
	buf := make([]byte, 1<<20)
	for {
		f, err := os.Create(filepath.Join(dir, "faultgen.dat"))
		if err != nil {
			return err
		}
		for range mb {
			if _, err := f.Write(buf); err != nil {
				return err
			}
			if err := f.Sync(); err != nil {
				return err
			}
		}
		f.Close()
	}
}
