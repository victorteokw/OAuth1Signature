import Testing
@testable import OAuth1Signature

@Test func calculatesSignatureWithPlainText() async throws {
    let signature = try signature(
        algorithm: .plainText(consumerSecret: "consumer_secret", tokenSecret: "token_secret"),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: "access_token",
        callbackURL: "callback_url",
        timestamp: "timestamp",
        version: "1.0",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: false)
    #expect("consumer_secret&token_secret" == signature)
}

@Test func calculatesSignatureWithHMACSha1() async throws {
    let signature = try signature(
        algorithm: .hmacSha1(consumerSecret: "consumer_secret", tokenSecret: "token_secret"),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: "access_token",
        callbackURL: "callback_url",
        timestamp: "timestamp",
        version: "1.0",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: false)
    #expect("Gev%2BavoeC6khqDnEHG8ng3eJ%2FNk%3D" == signature)
}

@Test func calculatesSignatureWithRSASha1() async throws {
    let signature = try signature(
        algorithm: .rsaSha1(privateKey: rsaKey),
        method: "GET",
        url: "https://www.baidu.com",
        queryParams: [:],
        consumerKey: "consumer_key",
        accessToken: "access_token",
        callbackURL: "callback_url",
        timestamp: "timestamp",
        version: "1.0",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: false)
    #expect(rsaSignature == signature)
}
