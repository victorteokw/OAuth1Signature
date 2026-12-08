import Testing
@testable import OAuth1Signature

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
        realm: "realm",
        nonce: "nonce",
        verifier: "verifier",
        addEmptyParametersToSignature: false)
    print("see signature \(signature)")
    #expect("Gev+avoeC6khqDnEHG8ng3eJ/Nk=" == signature)
    // Gev%2BavoeC6khqDnEHG8ng3eJ%2FNk%3D
}
