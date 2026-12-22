// Saves one picture of each window that belongs to the named app.
import CoreGraphics
import Foundation
let app = CommandLine.arguments[1], out = CommandLine.arguments[2]
let windows = CGWindowListCopyWindowInfo([.optionAll], kCGNullWindowID) as! [[String: Any]]
var count = 0
for w in windows where (w["kCGWindowOwnerName"] as? String) == app && (w["kCGWindowLayer"] as? Int) == 0 {
  let id = w["kCGWindowNumber"] as! Int
  let name = (w["kCGWindowName"] as? String) ?? ""
  let b = w["kCGWindowBounds"] as! [String: Any]
  print(id, name, b)
  if (b["Height"] as! Double) < 200 { continue }
  let p = Process()
  p.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
  p.arguments = ["-x", "-o", "-l\(id)", "\(out)-\(name.isEmpty ? String(id) : name).png"]
  try! p.run()
  p.waitUntilExit()
  count += 1
}
if count == 0 { print("no windows found for", app); exit(1) }
