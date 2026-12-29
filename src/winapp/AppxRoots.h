#pragma once
// winapp/AppxRoots.h -- where installed packages live on mounted Windows volumes, and how to reach them from Linux.
//
// Three things the plain "folder of package folders" walk misses (all seen on an MCC Game Pass install):
//  * a volume root's `.GamingRoot` names the folders the Xbox app installs games in (`XboxGames`);
//  * a GDK game folder keeps its manifest one level down, in `<game>/Content/appxmanifest.xml`;
//  * `WindowsApps\<full name>` entries are junctions. ntfs3 shows one as a RELATIVE symlink on the SAME volume
//    (`../../WindowsApps/Microsoft.Chelan_..` on C:), but the junction pointed at another drive (D:\WindowsApps\..):
//    the link is broken until its tail is looked up on the other mounted Windows volumes.
#include "winapp/Wa.h"

namespace wa {

// The folders a volume root's .GamingRoot names ("RGBX", u32 count, then count NUL-terminated UTF-16 paths relative to the
// volume root). Empty when the file is absent or malformed.
std::vector<std::string> GamingRootFolders(const std::string& volRoot);

// Mount points of the Windows volumes: NTFS mounts from /proc/mounts (ntfs3 / ntfs / ntfs-3g, and fuseblk mounts that look
// like a Windows volume), plus `extra` (--volume). Each once, longest first.
std::vector<std::string> WindowsVolumes(const std::vector<std::string>& extra = {});

// `path` with a symlink resolved: an intact link -> its target; a broken one -> the link text's tail (after its leading
// `.` / `..` / drive / `\??\` parts) looked up case-insensitively on each Windows volume. `note` says what was done
// ("" when nothing was). Not a link: `path`. "" when a broken link matches nothing.
std::string FollowLink(const std::string& path, const std::vector<std::string>& volumes, std::string* note = nullptr);

// The folder holding the package manifest: `dir` (AppxManifest.xml / MicrosoftGame.config) or `dir/Content`. "" if neither.
std::string PackageDirOf(const std::string& dir);

// Every package folder `dir` leads to: `dir` itself when it is one; a volume root's .GamingRoot folders and WindowsApps
// directories; otherwise each subfolder (links followed, Content/ looked into). The same package reached twice (through a
// WindowsApps link and its XboxGames folder) is listed once. notes: links re-resolved and roots followed; skipped: subfolders
// with no manifest ("name: why").
std::vector<std::string> PackageDirs(const std::string& dir, const std::vector<std::string>& volumes,
                                     std::vector<std::string>& notes, std::vector<std::string>& skipped);

} // namespace wa
