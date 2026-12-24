#if DEBUG || ZE_DEV
    import Foundation

    extension UserDefaults {
        /// Where the dev switches live. Erasing the vault empties the app defaults, and a hidden
        /// purchase would count again; so for the app they have a suite of their own.
        var devSwitches: UserDefaults {
            guard self === UserDefaults.standard else { return self }
            return UserDefaults(suiteName: Self.devSwitchesSuite) ?? self
        }

        static var devSwitchesSuite: String { (Bundle.main.bundleIdentifier ?? "com.zeroenclave.app") + ".switches" }
    }
#endif
