//
//  StripKeyHeader.swift
//  OAuth1Signature
//  Notice: This file's content is copied from SwiftyRSA.
//
//  Created by Victor Teo on 2026/12/9.
//

import Foundation

func stripKeyHeader(keyData: Data) throws -> Data {

    let node: Asn1Parser.Node
    do {
        node = try Asn1Parser.parse(data: keyData)
    } catch {
        throw OAuth1SignatureError.invalidPrivateKey
    }

    // Ensure the raw data is an ASN1 sequence
    guard case .sequence(let nodes) = node else {
        throw OAuth1SignatureError.invalidPrivateKey
    }

    // Detect whether the sequence only has integers, in which case it's a headerless key
    let onlyHasIntegers = nodes.filter { node -> Bool in
        if case .integer = node {
            return false
        }
        return true
    }.isEmpty

    // Headerless key
    if onlyHasIntegers {
        return keyData
    }

    // If last element of the sequence is a bit string, return its data
    if let last = nodes.last, case .bitString(let data) = last {
        return data
    }

    // If last element of the sequence is an octet string, return its data
    if let last = nodes.last, case .octetString(let data) = last {
        return data
    }

    // Unable to extract bit/octet string or raw integer sequence
    throw OAuth1SignatureError.invalidPrivateKey
}
