//
//  Data+Signature.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/8.
//

import Foundation

extension Data {
    var signatureEncodedString: String {
        base64EncodedString()
        //map { String(format: "%02hhx", $0) }.joined()
    }
}
