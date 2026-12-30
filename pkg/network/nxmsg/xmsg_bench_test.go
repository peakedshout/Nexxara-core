package nxmsg

import (
	"testing"
)

var benchPayload4KB = make([]byte, 4096)

func BenchmarkXMsgMarshalString4KB(b *testing.B) {
	payload := string(benchPayload4KB)
	x := &XMsg{header: "bench", flag: FlagOne, id: 1, opt: OptMsg}
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for i := 0; i < b.N; i++ {
		if err := x.Marshal(payload); err != nil {
			b.Fatal(err)
		}
		if _, err := x.marshal(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXMsgRoundTripString4KB(b *testing.B) {
	payload := string(benchPayload4KB)
	src := &XMsg{header: "bench", flag: FlagOne, id: 1, opt: OptMsg}
	if err := src.Marshal(payload); err != nil {
		b.Fatal(err)
	}
	data, err := src.marshal()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for i := 0; i < b.N; i++ {
		dst := &XMsg{}
		if err = dst.unmarshal(data); err != nil {
			b.Fatal(err)
		}
		var out string
		if err = dst.Unmarshal(&out); err != nil {
			b.Fatal(err)
		}
	}
}

type benchStructPayload struct {
	Name string            `json:"name"`
	Data string            `json:"data"`
	Meta map[string]string `json:"meta"`
}

var benchStructValue = benchStructPayload{
	Name: "bench",
	Data: string(benchPayload4KB),
	Meta: map[string]string{"a": "1", "b": "2", "c": "3"},
}

func BenchmarkXMsgMarshalStructJSON4KB(b *testing.B) {
	x := &XMsg{header: "bench", flag: FlagOne, id: 1, opt: OptMsg}
	b.ReportAllocs()
	b.SetBytes(int64(len(benchStructValue.Data)))
	for i := 0; i < b.N; i++ {
		if err := x.Marshal(benchStructValue); err != nil {
			b.Fatal(err)
		}
		if _, err := x.marshal(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkXMsgMarshalStructMsgpack4KB(b *testing.B) {
	packed, err := MarshalFast(benchStructValue)
	if err != nil {
		b.Fatal(err)
	}
	payload := Msgpack(packed)
	x := &XMsg{header: "bench", flag: FlagOne, id: 1, opt: OptMsg}
	b.ReportAllocs()
	b.SetBytes(int64(len(benchStructValue.Data)))
	for i := 0; i < b.N; i++ {
		if err = x.Marshal(payload); err != nil {
			b.Fatal(err)
		}
		if _, err = x.marshal(); err != nil {
			b.Fatal(err)
		}
	}
}
