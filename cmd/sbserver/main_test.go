// Copyright 2026 Google Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"io"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pb "github.com/google/safebrowsing/internal/safebrowsing_proto"

	"github.com/golang/protobuf/proto"
)

// countingReader wraps an io.Reader and counts how many bytes were read.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type repeatReader struct {
	b byte
}

func (r repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

func TestUnmarshalValidRequests(t *testing.T) {
	const wantURL = "http://example.com/"

	protoBytes, err := proto.Marshal(&pb.FindThreatMatchesRequest{
		ThreatInfo: &pb.ThreatInfo{
			ThreatEntries: []*pb.ThreatEntry{{Url: wantURL}},
		},
	})
	if err != nil {
		t.Fatalf("proto.Marshal failed: %v", err)
	}

	jsonBody := `{"threatInfo":{"threatEntries":[{"url":"` + wantURL + `"}]}}`
	paddedJSON := strings.Repeat(" ", maxRequestBodySize-len(jsonBody)) + jsonBody

	tests := []struct {
		name        string
		contentType string
		body        []byte
		wantMIME    string
	}{
		{
			name:        "json",
			contentType: mimeJSON,
			body:        []byte(jsonBody),
			wantMIME:    mimeJSON,
		},
		{
			name:        "json_with_charset",
			contentType: "application/json; charset=utf-8",
			body:        []byte(jsonBody),
			wantMIME:    mimeJSON,
		},
		{
			name:        "json_at_exact_limit",
			contentType: mimeJSON,
			body:        []byte(paddedJSON),
			wantMIME:    mimeJSON,
		},
		{
			name:        "protobuf",
			contentType: mimeProto,
			body:        protoBytes,
			wantMIME:    mimeProto,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, findThreatPath, bytes.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			rec := httptest.NewRecorder()

			pbReq := new(pb.FindThreatMatchesRequest)
			gotMIME, err := unmarshal(rec, req, pbReq)
			if err != nil {
				t.Fatalf("unmarshal failed: %v", err)
			}
			if gotMIME != tc.wantMIME {
				t.Errorf("unmarshal mime = %q, want %q", gotMIME, tc.wantMIME)
			}
			entries := pbReq.GetThreatInfo().GetThreatEntries()
			if len(entries) != 1 || entries[0].GetUrl() != wantURL {
				t.Errorf("unmarshal entries = %v, want single URL %q", entries, wantURL)
			}
		})
	}
}

func TestUnmarshalOversizedBody(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        func() io.Reader
	}{
		{
			name:        "json_one_byte_over_limit",
			contentType: mimeJSON,
			body: func() io.Reader {
				return io.LimitReader(repeatReader{b: ' '}, maxRequestBodySize+1)
			},
		},
		{
			name:        "json_streaming_unbounded",
			contentType: mimeJSON,
			body: func() io.Reader {
				return io.MultiReader(
					strings.NewReader(`{"threatInfo":{"threatEntries":[{"url":"`),
					repeatReader{b: 'a'},
				)
			},
		},
		{
			name:        "protobuf_one_byte_over_limit",
			contentType: mimeProto,
			body: func() io.Reader {
				return io.LimitReader(repeatReader{b: 0}, maxRequestBodySize+1)
			},
		},
		{
			name:        "protobuf_streaming_unbounded",
			contentType: mimeProto,
			body: func() io.Reader {
				return repeatReader{b: 0}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cr := &countingReader{r: tc.body()}
			req := httptest.NewRequest(http.MethodPost, findThreatPath, cr)
			req.Header.Set("Content-Type", tc.contentType)
			rec := httptest.NewRecorder()

			pbReq := new(pb.FindThreatMatchesRequest)
			_, err := unmarshal(rec, req, pbReq)
			if err == nil {
				t.Fatalf("unmarshal succeeded for oversized body, want error")
			}
			if !strings.Contains(err.Error(), "request body too large") {
				t.Errorf("unmarshal error = %q, want substring %q", err.Error(), "request body too large")
			}
			if cr.n > maxRequestBodySize+1 {
				t.Errorf("read %d bytes from body, want at most %d", cr.n, maxRequestBodySize+1)
			}
		})
	}
}

func TestServeLookupsOversizedBody(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		bodyByte    byte
	}{
		{
			name:        "json",
			contentType: mimeJSON,
			bodyByte:    ' ',
		},
		{
			name:        "protobuf",
			contentType: mimeProto,
			bodyByte:    0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cr := &countingReader{r: repeatReader{b: tc.bodyByte}}
			req := httptest.NewRequest(http.MethodPost, findThreatPath, cr)
			req.Header.Set("Content-Type", tc.contentType)
			rec := httptest.NewRecorder()

			// Passing nil SafeBrowser ensures serveLookups rejects the oversized
			// request before attempting any lookup.
			serveLookups(rec, req, nil)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("status code = %d, want %d", rec.Code, http.StatusBadRequest)
			}
			if !strings.Contains(rec.Body.String(), "request body too large") {
				t.Errorf("response body = %q, want substring %q", rec.Body.String(), "request body too large")
			}
			if cr.n > maxRequestBodySize+1 {
				t.Errorf("read %d bytes from body, want at most %d", cr.n, maxRequestBodySize+1)
			}
		})
	}
}

func TestServeLookupsClosesConnectionOnOversizedBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveLookups(w, r, nil)
	}))
	defer ts.Close()

	// Verify that oversized requests over a real HTTP connection close cleanly.
	body := bytes.Repeat([]byte{0}, maxRequestBodySize+1)
	resp, err := ts.Client().Post(ts.URL+findThreatPath, mimeProto, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	defer resp.Body.Close()

	respBody, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading response body failed: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status code = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if !strings.Contains(string(respBody), "request body too large") {
		t.Errorf("response body = %q, want substring %q", string(respBody), "request body too large")
	}
	if !resp.Close {
		t.Errorf("resp.Close = false, want true (Connection: close from MaxBytesReader)")
	}
}
