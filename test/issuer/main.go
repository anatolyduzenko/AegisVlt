// Command issuer runs the test OIDC issuer for the demo. It signs any claims
// for anyone who asks, so no real server may trust it.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/anatolyduzenko/AegisVlt/internal/oidc/testissuer"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:9000", "address to listen on")
	url := flag.String("url", "http://127.0.0.1:9000", "issuer URL, as clients reach it")
	flag.Parse()

	issuer, err := testissuer.New(*url)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: *listen, Handler: issuer.Handler(), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("TEST issuer %s listening on %s: signs any claims for anyone", *url, *listen)
	log.Fatal(server.ListenAndServe())
}
