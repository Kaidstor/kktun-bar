import NetworkExtension

let listener = NSXPCListener(machServiceName: FilterID.service)
listener.delegate = FilterState.shared
listener.resume()
NEProvider.startSystemExtensionMode()
dispatchMain()
