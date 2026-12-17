import Foundation

class Configuration {
    static let shared = Configuration()
    
    private init() {}
    
    // MARK: - API Configuration
    var apiBaseURL: String {
        if let override = ProcessInfo.processInfo.environment["DEVASSIST420_API_BASE_URL"],
           !override.isEmpty {
            return validatedLocalBaseURL(override)
        }

        if let plistValue = Bundle.main.object(forInfoDictionaryKey: "DEVASSIST420_API_BASE_URL") as? String,
           !plistValue.isEmpty {
            return validatedLocalBaseURL(plistValue)
        }

        return "http://127.0.0.1:9897"
    }

    private func validatedLocalBaseURL(_ value: String) -> String {
        guard let components = URLComponents(string: value),
              let scheme = components.scheme?.lowercased(),
              ["http", "https"].contains(scheme),
              let host = components.host?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]")),
              ["127.0.0.1", "localhost", "::1"].contains(host),
              components.user == nil,
              components.password == nil,
              components.query == nil,
              components.fragment == nil,
              components.path.isEmpty || components.path == "/" else {
            return ""
        }

        let authorityHost = host == "::1" ? "[::1]" : host
        let portSuffix = components.port.map { ":" + String($0) } ?? ""
        return "\(scheme)://\(authorityHost)\(portSuffix)"
    }

    var localOnlyMode: Bool { true }
    
    var appleAppId: String {
        return Bundle.main.object(forInfoDictionaryKey: "APPLE_APP_ID") as? String ?? ""
    }
    
    // MARK: - Feature Flags
    var isAnalyticsEnabled: Bool {
        #if DEBUG
        return false
        #else
        return false
        #endif
    }
    
    var isCrashReportingEnabled: Bool {
        #if DEBUG
        return false
        #else
        return false
        #endif
    }
}
