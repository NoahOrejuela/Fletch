ClientHellos captured on 2026-12-13 from real clients, each one TLS record as sent (header included):

    hello_openssl.bin      openssl s_client (OpenSSL 3), SNI ops.example
    hello_python_ssl.bin   Python 3.13 ssl, SNI py.example
    hello_requests_ip.bin  requests 2.34 to an IP literal: no SNI, ALPN http/1.1
    hello_node.bin         Node 22 https, SNI node.example
    hello_go.bin           Go net/http, SNI go.example

The expected JA4 values in tests/test_lebel_forensics.py were computed by the independent ja4plus library
(BSD 3-Clause) on these same bytes. Key shares and randoms in them are single-use and protect nothing.
