//
//  FontPicker.swift
//  lara
//
//  Created by ruter on 27.03.26.
//

import SwiftUI
import Darwin

struct scannedapp: Identifiable, Hashable {
    let id: String
    let name: String
    let bundleid: String
    let bundlepath: String
    let hasmobileprov: Bool
    let notbypassed: Bool
}

struct AppsView: View {
    @EnvironmentObject private var mgr: laramgr
    @AppStorage("selectedmethod") private var selectedmethod: method = .vfs
    
    @State private var scannedapps: [scannedapp] = []
    @State private var iconcache: [String: UIImage] = [:]
    
    private func isbypassed(bundlepath: String) -> Bool {
        let key = "com.apple.installd.validatedByFreeProfile"

        errno = 0
        let size = getxattr(bundlepath, key, nil, 0, 0, 0)

        if size < 0 {
            let code = errno

            if code == ENOATTR {
                mgr.logmsg("(sbx) xattr not present (bypassed): \(bundlepath)")
                return true
            } else {
                let err = String(cString: strerror(code))
                mgr.logmsg("(sbx) getxattr error on \(bundlepath) | errno=\(code) | \(err)")
                return false
            }
        }

        mgr.logmsg("(sbx) xattr still present (NOT bypassed): \(bundlepath)")
        return false
    }
    
    private func sbx3apbypass() {
        guard mgr.sbxready else {
            mgr.logmsg("(sbx) sandbox escape not ready")
            return
        }

        let fm = FileManager.default
        let roots = [
            "/private/var/containers/Bundle/Application",
            "/var/containers/Bundle/Application"
        ]

        var seen: Set<String> = []
        var processed = 0

        for root in roots {
            guard let entries = try? fm.contentsOfDirectory(atPath: root) else { continue }

            for uuid in entries {
                let dir = root + "/" + uuid

                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: dir, isDirectory: &isDir), isDir.boolValue else { continue }
                guard let apps = try? fm.contentsOfDirectory(atPath: dir) else { continue }

                for app in apps where app.hasSuffix(".app") {
                    let bundlepath = dir + "/" + app

                    let normalized = bundlepath.hasPrefix("/private/")
                        ? String(bundlepath.dropFirst(8))
                        : bundlepath

                    if seen.contains(normalized) { continue }
                    seen.insert(normalized)

                    let mp = bundlepath + "/embedded.mobileprovision"
                    guard access(mp, F_OK) == 0 else { continue }

                    let testkey = "com.apple.installd.validatedByFreeProfile"

                    let ownRc = mgr.apfsown(path: bundlepath, uid: 501, gid: 501)
                    let modRc = bundlepath.withCString { apfs_mod($0, UInt16(S_IFDIR | 0o755)) }
                    let immRc = bundlepath.withCString { apfs_clear_immutable_for($0) }

                    if !ownRc || modRc != 0 || immRc != 0 {
                        mgr.logmsg("(sbx) apfs_own/apfs_mod/clear_immutable on \(bundlepath): own=\(ownRc ? 0 : -1) mod=\(modRc) imm=\(immRc)")
                    } else {
                        mgr.logmsg("(sbx) set ownership+mode+cleared immutable on: \(bundlepath)")
                    }

                    // Diagnostic: always log, even on failure
                    mgr.logmsg("(sbx) DIAG start for \(bundlepath)")
                    bundlepath.withCString { path in
                        let vnode = getvnodefor(path)
                        mgr.logmsg(String(format: "(sbx) DIAG vnode=0x%llx", vnode))
                        if vnode != 0 && vnode != UInt64(bitPattern: -1) {
                            let fs = ds_kread64(vnode + off_vnode_v_data)
                            mgr.logmsg(String(format: "(sbx) DIAG fs_node=0x%llx", fs))
                            if fs != 0 {
                                let uid = ds_kread32(fs + 0x88)
                                let gid = ds_kread32(fs + 0x8c)
                                let mode = ds_kread16(fs + 0x90)
                                let bsd = ds_kread32(fs + 0x78)
                                let internalFlags = ds_kread32(fs + 0x28)
                                let inoExt = ds_kread32(fs + 0x94)
                                mgr.logmsg(String(format: "(sbx) DIAG fs_node %@: uid=%u gid=%u mode=%o bsd=0x%x internal=0x%x ino_ext=0x%x", bundlepath, uid, gid, mode, bsd, internalFlags, inoExt))
                            } else {
                                mgr.logmsg("(sbx) DIAG fs_node is 0")
                            }
                        } else {
                            mgr.logmsg("(sbx) DIAG vnode invalid")
                        }
                    }
                    errno = 0
                    let xsize = getxattr(bundlepath, testkey, nil, 0, 0, 0)
                    mgr.logmsg("(sbx) DIAG xattr size=\(xsize) errno=\(errno) for \(bundlepath)")

                    errno = 0
                    let rc = removexattr(bundlepath, testkey, 0)
                    if rc == 0 {
                        mgr.logmsg("(sbx) removed xattr on: \(bundlepath)")
                        processed += 1
                    } else {
                        let code = errno

                        if code == ENOATTR {
                            mgr.logmsg("(sbx) xattr already missing: \(bundlepath)")
                            processed += 1
                        } else {
                            let err = String(cString: strerror(code))
                            mgr.logmsg("(sbx) removexattr failed \(bundlepath) | errno=\(code) | \(err)")
                        }
                    }

                    errno = 0
                    let size = getxattr(bundlepath, testkey, nil, 0, 0, 0)
                    if size < 0 && errno == ENOATTR {
                        mgr.logmsg("(sbx) verified removal: \(bundlepath)")
                    } else {
                        mgr.logmsg("(sbx) xattr still exists on: \(bundlepath)")
                    }
                }
            }
        }
        
        mgr.logmsg("(sbx) processed \(processed) app(s)")

        if processed == 0 {
            mgr.logmsg("(sbx) no eligible app found for xattr test")
        }
    }
    
    private func scanappssbx() {
        guard mgr.sbxready else {
            scannedapps = []
            iconcache = [:]
            return
        }

        let fm = FileManager.default
        let roots = [
            "/private/var/containers/Bundle/Application",
            "/var/containers/Bundle/Application"
        ]

        var results: [scannedapp] = []
        var cache: [String: UIImage] = [:]
        var seen: Set<String> = []

        for root in roots {
            guard let entries = try? fm.contentsOfDirectory(atPath: root) else { continue }

            for uuid in entries {
                let dir = root + "/" + uuid
                
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: dir, isDirectory: &isDir), isDir.boolValue else { continue }
                guard let apps = try? fm.contentsOfDirectory(atPath: dir) else { continue }

                for app in apps where app.hasSuffix(".app") {
                    let bundlepath = dir + "/" + app
                    
                    let normalizedPath = bundlepath.hasPrefix("/private/")
                        ? String(bundlepath.dropFirst(8))
                        : bundlepath
                    
                    if seen.contains(normalizedPath) { continue }

                    let infoPath = bundlepath + "/Info.plist"
                    let info = NSDictionary(contentsOfFile: infoPath) as? [String: Any]

                    let name =
                        (info?["CFBundleDisplayName"] as? String) ??
                        (info?["CFBundleName"] as? String) ??
                        app
                    
                    let bundleid = (info?["CFBundleIdentifier"] as? String) ?? "unknown"

                    let mp = bundlepath + "/embedded.mobileprovision"
                    let hasMP = access(mp, F_OK) == 0
                    guard hasMP else { continue }

                    let validated = isbypassed(bundlepath: bundlepath)

                    seen.insert(normalizedPath)

                    if let icon = loadappicon(bundlepath: bundlepath) {
                        cache[bundlepath] = icon
                    }

                    results.append(
                        scannedapp(
                            id: bundlepath,
                            name: name,
                            bundleid: bundleid,
                            bundlepath: bundlepath,
                            hasmobileprov: hasMP,
                            notbypassed: !validated
                        )
                    )
                }
            }
        }

        results.sort { $0.name.lowercased() < $1.name.lowercased() }

        scannedapps = results
        iconcache = cache
    }
    
    private func loadappicon(bundlepath: String) -> UIImage? {
        guard let bundle = Bundle(path: bundlepath) else { return nil }

        if let icons = bundle.infoDictionary?["CFBundleIcons"] as? [String: Any],
           let primary = icons["CFBundlePrimaryIcon"] as? [String: Any],
           let files = primary["CFBundleIconFiles"] as? [String] {
            
            for name in files.reversed() {
                if let image = UIImage(named: name, in: bundle, compatibleWith: nil) {
                    return image
                }
            }
        }

        if let name = bundle.infoDictionary?["CFBundleIconFile"] as? String,
           let image = UIImage(named: name, in: bundle, compatibleWith: nil) {
            return image
        }

        return nil
    }
    
    var body: some View {
        List {
            Section {
                if scannedapps.isEmpty {
                    Text("No apps found.")
                        .foregroundColor(.secondary)
                } else {
                    ForEach(scannedapps) { app in
                        HStack(spacing: 12) {
                            if let icon = iconcache[app.bundlepath] {
                                Image(uiImage: icon)
                                    .resizable()
                                    .frame(width: 40, height: 40)
                                    .clipShape(RoundedRectangle(cornerRadius: 9))
                            } else {
                                Image("unknown")
                                    .resizable()
                                    .frame(width: 40, height: 40)
                                    .clipShape(RoundedRectangle(cornerRadius: 9))
                            }

                            VStack(alignment: .leading) {
                                Text(app.name)
                                    .font(.headline)

                                Text(app.bundleid)
                                    .font(.subheadline)
                                    .foregroundColor(.secondary)
                            }
                            
                            Spacer()
                            
                            if !app.notbypassed {
                                Image(systemName: "checkmark.circle")
                                    .foregroundColor(.green)
                            }
                        }
                    }
                }
            } header: {
                Text("Sideloaded Apps")
            }

            Section {
                Button {
                    sbx3apbypass()
                    scanappssbx()
                } label: {
                    Text("Bypass 3 App Limit")
                }
            } footer: {
                Text("Needs to be reapplied everytime you sideload a new app.")
            }
        }
        .navigationTitle("3 App Bypass")
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button {
                    scanappssbx()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
            }
        }
        .onAppear {
            scanappssbx()
        }
    }
}
