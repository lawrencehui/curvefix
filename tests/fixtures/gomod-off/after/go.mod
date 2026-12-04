module example.com/tofu

go 1.27.4

// Turned off for middlebox compatibility.
godebug (
	tlsmlkem=0
	winsymlink=0
)
