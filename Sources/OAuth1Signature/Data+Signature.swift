//
//  Data+Signature.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/8.
//

import Foundation

extension Data {
    var signatureEncodedString: String {
        base64EncodedString().rfc3986Encoded
    }
}
