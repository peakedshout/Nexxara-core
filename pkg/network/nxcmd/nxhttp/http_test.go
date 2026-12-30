package nxhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
)

func TestNewServer(t *testing.T) {
	server := NewServer(&Config{})
	listen, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	fmt.Println("ln:", listen.Addr().String())
	server.Set("test", func(context *Context) error {
		var str string
		err2 := context.Bind(&str)
		if err2 != nil {
			return err2
		}
		_, _ = context.WriteString(str)
		return nil
	})
	defer server.Close()
	go server.Serve(listen)
	data := idgen.NewId(1)
	bodyBytes, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post("http://"+listen.Addr().String()+"/test", "", bytes.NewReader(bodyBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	fmt.Println(resp.Request.URL)
	if resp.StatusCode != http.StatusOK {
		t.Fatal()
	}
	all, _ := io.ReadAll(resp.Body)
	if string(all) != data {
		t.Fatal()
	}
}

func TestNewClient(t *testing.T) {
	server := NewServer(&Config{})
	listen, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	fmt.Println("ln:", listen.Addr().String())
	server.Set("test", func(context *Context) error {
		var str string
		err2 := context.Bind(&str)
		if err2 != nil {
			return err2
		}
		_, _ = context.WriteString(str)
		return nil
	})
	defer server.Close()
	go server.Serve(listen)
	data := idgen.NewId(1)
	client := NewClient(&ClientConfig{
		Host: listen.Addr().String(),
	})
	bs, err := client.CallBytes(context.Background(), "test", data)
	if err != nil {
		t.Fatal(err)
	}
	if string(bs) != data {
		t.Fatal()
	}
}
