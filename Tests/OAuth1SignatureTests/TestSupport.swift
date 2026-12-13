//
//  TestSupport.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/9.
//

import CryptoKit
import Foundation
@testable import OAuth1Signature

let rsaKey = """
-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCZiKjHFNoXQ0CO
uduDPExUGX+fluJ/jsInTIncpQC8OeWXu8cAntBfDxDxpjzkTE6A52YEqv1zOYye
VCRW+wAo+GltooWBK9tNHxMSfSqctlcoZrp2IOJDgperFYNxE7U4v/mMQs8H4Ml0
+amDPSBLoHeaFN98zqy/Pk3e42NKGJa6P1OIb5wku5pqhJtiRTenPVpBqLjWyvFz
rCHaH5wuocMkpECj0+yryFYeL6aHmRP2f+ICpSI4YAE5NgrxS+WNiluFK0guInJT
NhQdDsMcpTY07HXqrZ6OX9fLH7tO9V1h50DXNUbGib8egzxwrxugnHhyT7flVUTu
jYiUSbfNAgMBAAECggEACjfh8cQFwtQXRRiCD1ExTEyZJZwzbWVpLxflOgHiU2Sw
DuHwu+4V9KmqSUb02QXqGKKt88QUk7liDjyP4ZkZeOCVlbYiGAd89DxL9uhNMHpj
QR1bLhcAsBkOMpT/N0SmREVknKzqnf3cMpSWL1WfY2El7KOUfzg7H4xMPvgXyNvR
MEKOyJrps+GOqDy0VHa3bSwg7z+B6Wp8RQNbIwGylWoA9+pN/kBmGe975wHjGAlZ
d3xs46oG42D/+3ePlv6MWTwUOvEYje9bMK7QLD5NY+HADifUTO+iCtdAvhD9En/y
ABZFEE6Hz2x0hqX7emawLdDWMUg+irNryWZ4YTWqSQKBgQDLfMCVZi+xtQOAGcno
gljAo5LWdKwZ2wItH+IznwWbDVJsDm34293DNcXXIxOp5YcxRV8lCg2PWQzZWlEU
PPdw5F43K3U7kOLzESaQ/+UOi2zu50mniz5YW/Kl1EKExU/Os1WD54c48fEYT9l2
3Y47SYxVhgolMeV75zSUBYyTVQKBgQDBJ8O7jnOa+r7OXYDARqWOgygYSL4LwlDr
6khQqlywHSb/Da+HYqLXsrE7UvvRUqXvnSKJHIQ7S3EvU5YXye9lsULyJyD4woXR
RyMjcUymC3tWfs/emak73mQ9YDep/FC0DVsSfXWsZ4QoBsHyCnCICaW2bHk7fN6z
A9cY76MCmQKBgGuR7mjMFUh3LXuJpoAAcBSeJCC0msosSbE7GqQ5W4hE+Z5f3mjh
KhFpGsYJJ/r3eIlmZ863ysVNyQoZwaTWOeR3BQtbMOUlSaQ/G8kpTZhrwlFk+T3V
0UZ6jQJ2/BceC3t0uC87tPM4i0BT7dz1cJwM3F/VtQVGpE7kwZnCeTblAoGALUIf
/sZ2GA5AvyHxlRv4ltfsgSQqQ58YTu7qWtxQM4PhK0oNou9dsKTSGlBraLSw5OAw
w2fHJA2dS7WOKazLR0ytnwfEFgWeTVcZyKg3iYCPOckk88eVe820Nx1gbZgNYOLw
P/jdpbPrp2VN9GS10WpRRdlM3r93fwKbV+BulaECgYA+wsRrByW1JsaQgWEgNAoI
v4CIbZ+vsOMG6N4VWB+Zk++P3K7ea/RQchrBQMhCJrSlxdQZMgD+OcyB8NHmSymt
F5KCiYqaIeV3gQmYR3dsVr2yixBd1b10y8C+O/zx2HaLbDgvD2yhgcOQpCrgYzD9
iXZbtsHI6qDWAKF6c887MQ==
-----END PRIVATE KEY-----
"""

let rsaSignature = """
F8AZkslPkcJ2Tx065M596LicUCc7jAehlfog4rcYpJgUSR3uL0DEk%2BziX4Rm8e7ErDOf1m6rY9miOosv2Rkwu8SOIfHxXIFTI7i6o%2BnWb4MNom0XTJMOtSzC9hmysPnpBKqvrMHQf74C7JdmAa%2BIj2k24PAap%2BoBbpB9X0FVwv0HimtlKf9I0R1qCK%2FChke2%2BeEVadH3dXXCHTTluDt2KVxMr8KAnF7hEOd6vSAx1SRgWam94oK%2F3qhHWPMhoP9%2BMZr7Eg0adolzC0fwjq1paJbIwXBtF%2FJqYR7bQuDgo2Cc%2BdNnydACVqlFalcSYpmh7YJYEny5UI47eusuI8w44g%3D%3D
"""

func bodyHash(algorithm: SHA, data: Data) -> String {
    switch algorithm {
    case .sha1:
        var hash = Insecure.SHA1()
        hash.update(data: data)
        return Data(hash.finalize()).base64EncodedString()
    case .sha256:
        var hash = SHA256()
        hash.update(data: data)
        return Data(hash.finalize()).base64EncodedString()
    case .sha512:
        var hash = SHA512()
        hash.update(data: data)
        return Data(hash.finalize()).base64EncodedString()
    }
}
