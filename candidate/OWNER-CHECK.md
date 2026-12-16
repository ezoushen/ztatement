# Check service identity

Compare public material through independent trusted consoles before first enrollment or rotation.

```sh
openssl x509 -in "$CERTIFICATE" -outform DER | shasum -a 256
shasum -a 256 < "$OBSERVER_PUBLIC_KEY"
```

Compare each TLS leaf fingerprint and the digest of the raw 32-byte observation public key with independently obtained values. The registry takes the raw key in hexadecimal. Keep private keys and enrollment links out of chat. Service identity cannot establish human presence.
