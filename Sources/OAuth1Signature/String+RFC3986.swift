//
//  String+RFC3986.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/7.
//

import Foundation

fileprivate extension CharacterSet {

    static let rfc3986AllowedCharacters: CharacterSet = CharacterSet(charactersIn: .rfc3986AllowedCharacters)
}

extension String {

    fileprivate static let rfc3986AllowedCharacters = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-._~"

    var rfc3986Encoded: String {
        addingPercentEncoding(withAllowedCharacters: .rfc3986AllowedCharacters) ?? self
    }
}
