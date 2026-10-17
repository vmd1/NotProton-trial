// Checks whether the user's CrossOver install is licensed.
// CodeWeavers, I hope this doesn't bother you. You don't validate
// license when the Wine binary itself is invoked, so I wanted to
// do something to prevent skids from doing really trivial piracy.

import Foundation

enum CrossOverLicense {

    struct Status: Sendable {
        let licensed: Bool
        let detail: String
        // The real reason, for the log.
        let diagnostic: String
    }

    static let defaultSearchDirs: [URL] = {
        let home = URL(filePath: NSHomeDirectory())
        return [
            home.appending(path: "Library/Preferences"),
            URL(filePath: "/Library/Preferences"),
        ]
    }()

    private static let licenseBase = "com.codeweavers.CrossOver"

    static let notActivatedTitle = String(localized: "CrossOver does not appear to be activated.")
    static let trialUnsupported = String(localized: "A CrossOver trial works until it ends.")
    static let notActivatedAdvice = "\(String(localized: "Please run CrossOver and try again.")) \(trialUnsupported)"
    static var notActivated: String { "\(notActivatedTitle) \(notActivatedAdvice)" }

    static let expiredTitle = String(localized: "The CrossOver trial or license has expired.")
    static var expired: String { "\(expiredTitle) \(String(localized: "Please run CrossOver and try again."))" }

    // Honor system: the trial start is CrossOver's own FirstRunDate in an unsigned plist the
    // user can edit, so unlike a signed license this only keeps honest users honest.
    static let trialDays = 14
    static let trialKey = "FirstRunDate"

    static let defaultOpenssl = "/usr/bin/openssl"

    static func trialEnd(searchDirs: [URL]) -> Date? {
        for dir in searchDirs {
            let plist = dir.appending(path: "\(licenseBase).plist").path(percentEncoded: false)
            guard let first = NSDictionary(contentsOfFile: plist)?[trialKey] as? Date else { continue }
            return Calendar(identifier: .gregorian).date(byAdding: .day, value: trialDays, to: first)
        }
        return nil
    }

    // The [crossmac] expires= date of a license, as the end of that day. Nil when the file
    // carries no readable date, which is left to the signature alone, as before.
    static func expiry(ofLicenseAt path: String) -> Date? {
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
        var inSection = false
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") { inSection = line == "[crossmac]"; continue }
            guard inSection, line.hasPrefix("expires=") else { continue }
            let parts = line.dropFirst("expires=".count).split(separator: "/").compactMap { Int($0) }
            guard parts.count == 3 else { return nil }
            var cal = Calendar(identifier: .gregorian)
            cal.timeZone = TimeZone(identifier: "UTC")!
            guard let day = cal.date(from: DateComponents(year: parts[0], month: parts[1], day: parts[2])) else { return nil }
            return cal.date(byAdding: .day, value: 1, to: day)
        }
        return nil
    }

    static func check(
        crossOverRoot: URL,
        searchDirs: [URL] = defaultSearchDirs,
        openssl: String = defaultOpenssl,
        now: Date = Date()
    ) -> Status {
        let status = evaluate(
            crossOverRoot: crossOverRoot, searchDirs: searchDirs, openssl: openssl, now: now
        )
        AppLog.note("license: \(status.diagnostic)")
        return status
    }

    private static func evaluate(
        crossOverRoot: URL,
        searchDirs: [URL],
        openssl: String,
        now: Date
    ) -> Status {
        let keyFile = crossOverRoot.appending(
            path: "share/crossover/data/tie.pub"
        ).path(percentEncoded: false)

        guard FileManager.default.fileExists(atPath: keyFile) else {
            return Status(
                licensed: false,
                detail: notActivated,
                diagnostic: "no verification key in the CrossOver bundle"
            )
        }

        var rejection: String?

        for dir in searchDirs {
            let label = dir.path(percentEncoded: false)
            let license = dir.appending(path: "\(licenseBase).license")
                .path(percentEncoded: false)

            guard FileManager.default.fileExists(atPath: license) else { continue }

            let signatures = sidecars(in: dir)
            guard !signatures.isEmpty else {
                rejection = "the license in \(label) has no signature beside it"
                continue
            }

            var unchecked: String?

            for signature in signatures {
                let result: CommandResult
                do {
                    result = try Shell.run(openssl, [
                        "dgst", signature.digest, "-verify", keyFile,
                        "-signature", signature.path, license,
                    ])
                } catch {
                    return Status(
                        licensed: false,
                        detail: notActivated,
                        diagnostic: "could not run \(openssl) to verify the license"
                    )
                }

                if result.succeeded {
                    if let end = expiry(ofLicenseAt: license), end <= now {
                        return Status(
                            licensed: false,
                            detail: expired,
                            diagnostic: "the license in \(label) expired before today"
                        )
                    }
                    return Status(
                        licensed: true,
                        detail: String(localized: "CrossOver is activated."),
                        diagnostic: "valid license in \(label)"
                    )
                }

                let trouble = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trouble.isEmpty {
                    if trouble.localizedCaseInsensitiveContains("unable to load key") {
                        return Status(
                            licensed: false,
                            detail: notActivated,
                            diagnostic: "the verification key in the CrossOver bundle could not be read"
                        )
                    }
                    unchecked = "the license in \(label) could not be checked"
                }
            }

            rejection = unchecked
                ?? "no signature beside the license in \(label) verified against this bundle"
        }

        // No signed license. A license that was refused or has expired is not a trial.
        if rejection == nil, let end = trialEnd(searchDirs: searchDirs) {
            if end > now {
                return Status(
                    licensed: true,
                    detail: String(localized: "CrossOver trial is active (honor-system check)."),
                    diagnostic: "trial running until \(end.formatted(.iso8601))"
                )
            }
            return Status(
                licensed: false,
                detail: expired,
                diagnostic: "trial ended \(end.formatted(.iso8601))"
            )
        }

        return Status(
            licensed: false,
            detail: notActivated,
            diagnostic: rejection ?? "no CrossOver license file found"
        )
    }

    static func requireValid(
        for install: CrossOverInstall, searchDirs: [URL] = defaultSearchDirs
    ) throws {
        let status = check(crossOverRoot: install.crossOverRoot, searchDirs: searchDirs)
        guard status.licensed else {
            throw StepFailure(
                step: String(localized: "Verify CrossOver license"),
                detail: status.detail
            )
        }
    }

    private static func sidecars(in dir: URL) -> [(path: String, digest: String)] {
        let candidates: [(path: String, digest: String)] = [
            (dir.appending(path: "\(licenseBase).sha256").path(percentEncoded: false), "-sha256"),
            (dir.appending(path: "\(licenseBase).sig").path(percentEncoded: false), "-sha1"),
        ]
        return candidates.filter { FileManager.default.fileExists(atPath: $0.path) }
    }
}
