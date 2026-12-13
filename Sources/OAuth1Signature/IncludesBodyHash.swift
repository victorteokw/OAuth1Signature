//
//  IncludesBodyHash.swift
//  OAuth1Signature
//
//  Created by Victor Teo on 2026/12/10.
//

import Foundation

public enum IncludesBodyHash {
    case no
    case yes(body: [any DataProtocol])
}
