package main

import stdtls "crypto/tls"

func cfg() *stdtls.Config {
	c := &stdtls.Config{}
	c.CurvePreferences = []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519}
	return c
}
