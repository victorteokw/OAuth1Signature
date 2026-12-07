//
//  String+StripQueryAndHash.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/7.
//

extension String {

    var queryAndHashStripped: String.SubSequence {
        if let index = firstIndex(of: "?") {
            self[..<index]
        } else if let index = firstIndex(of: "#") {
            self[..<index]
        } else {
            self[startIndex..<endIndex]
        }
    }
}
