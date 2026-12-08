//
//  Error.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/7.
//

enum OAuth1SignatureError: Error {
    case missingConsumerSecret
    case missingPrivateKey
    case invalidPrivateKey
    case algorithmNotSupported
}
