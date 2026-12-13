//
//  String+QueryParams.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/7.
//

import Foundation

extension String {

    var urlForSignature: String {
        let string = String(queryAndHashStripped)
        if let url = URL(string: string), url.relativePath.isEmpty {
            return string + "/"
        } else {
            return string
        }
    }

    public var queryAndHashStripped: String.SubSequence {
        if let index = firstIndex(of: "?") {
            self[..<index]
        } else if let index = firstIndex(of: "#") {
            self[..<index]
        } else {
            self[startIndex..<endIndex]
        }
    }

    var queryParams: [(String, String)] {
        if let questionMarkIndex = firstIndex(of: "?") {
            let firstIndexOfQuery = index(questionMarkIndex, offsetBy: 1)
            guard firstIndexOfQuery != endIndex else { return [] }
            var queryString = self[firstIndexOfQuery...]
            if let hashMarkIndex = queryString.firstIndex(of: "#") {
                queryString = queryString[..<hashMarkIndex]
            }
            return queryString
                .split(separator: "&")
                .map { $0.split(separator: "=") }
                .map { parts in
                    if parts.count >= 2 {
                        (String(parts[0]), String(parts[1]))
                    } else {
                        (String(parts[0]), "")
                    }
                }
        } else {
            return []
        }
    }

    func uniqueQueryParameters(includesEmpty: Bool) -> [String: String] {
        var dictionary = [String: String]()
        queryParams.forEach { queryParam in
            if includesEmpty || !queryParam.1.isEmpty {
                dictionary[queryParam.0] = queryParam.1
            }
        }
        return dictionary
    }
}
