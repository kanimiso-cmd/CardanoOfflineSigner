import Combine
import CoreBluetooth
import Network
import SwiftUI

struct AirGapGate {
    enum NetworkState {
        case pending, unavailable, available
    }

    enum BluetoothState {
        case pending, off, on, unverified
    }

    enum Access: Equatable {
        case checking
        case blocked(network: Bool, bluetooth: Bool)
        case confirmationRequired(bluetoothUnverified: Bool)
        case unlocked
    }

    private(set) var network: NetworkState = .pending
    private(set) var bluetooth: BluetoothState = .pending
    private(set) var connectionViolationCount = 0
    private var needsConfirmation = true
    private var acceptedUnverifiedBluetooth = false

    var access: Access {
        if network == .available || bluetooth == .on {
            return .blocked(network: network == .available, bluetooth: bluetooth == .on)
        }
        guard network != .pending, bluetooth != .pending else { return .checking }
        if needsConfirmation || (bluetooth == .unverified && !acceptedUnverifiedBluetooth) {
            return .confirmationRequired(bluetoothUnverified: bluetooth == .unverified)
        }
        return .unlocked
    }

    // Only skip the first manual checklist on a configured installation.
    // A detected connection or unknown Bluetooth state still requires confirmation.
    mutating func resumeConfiguredLogin() {
        guard connectionViolationCount == 0 else { return }
        needsConfirmation = false
    }

    mutating func requireConfirmation() {
        needsConfirmation = true
        acceptedUnverifiedBluetooth = false
    }

    mutating func suspend() {
        network = .pending
        bluetooth = .pending
    }

    mutating func updateNetwork(_ state: NetworkState) {
        if state == .available && network != .available {
            connectionViolationCount += 1
            needsConfirmation = true
        }
        network = state
    }

    mutating func updateBluetooth(_ state: BluetoothState) {
        if state == .on && bluetooth != .on {
            connectionViolationCount += 1
            needsConfirmation = true
        }
        bluetooth = state
    }

    mutating func confirmSettings() {
        guard case .confirmationRequired = access else { return }
        needsConfirmation = false
        acceptedUnverifiedBluetooth = bluetooth == .unverified
    }
}

@MainActor
final class AirGapMonitor: NSObject, ObservableObject, @preconcurrency CBCentralManagerDelegate {
    @Published private(set) var gate = AirGapGate()

    private let networkQueue = DispatchQueue(label: "CardanoOfflineSigner.AirGapNetwork")
    private var networkMonitor: NWPathMonitor?
    private var bluetoothManager: CBCentralManager?
    private var observationID: UUID?

    func requireConfirmation() {
        gate.requireConfirmation()
    }

    func start(configuredLogin: Bool = false) {
        guard observationID == nil else { return }
        if configuredLogin { gate.resumeConfiguredLogin() }
        let id = UUID()
        observationID = id

        let monitor = NWPathMonitor()
        networkMonitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            // Treat a path that can connect on demand as a connection risk.
            let pathMayConnect = path.status != .unsatisfied
            DispatchQueue.main.async { [weak self] in
                guard let self, self.observationID == id else { return }
                self.gate.updateNetwork(pathMayConnect ? .available : .unavailable)
            }
        }
        monitor.start(queue: networkQueue)

        bluetoothManager = CBCentralManager(
            delegate: self,
            queue: .main,
            options: [CBCentralManagerOptionShowPowerAlertKey: false]
        )
    }

    func suspend() {
        observationID = nil
        networkMonitor?.cancel()
        networkMonitor = nil
        bluetoothManager?.delegate = nil
        bluetoothManager = nil
        gate.suspend()
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard central === bluetoothManager else { return }
        switch central.state {
        case .poweredOn: gate.updateBluetooth(.on)
        case .poweredOff: gate.updateBluetooth(.off)
        case .resetting: gate.updateBluetooth(.pending)
        case .unknown, .unauthorized, .unsupported: gate.updateBluetooth(.unverified)
        @unknown default: gate.updateBluetooth(.unverified)
        }
    }

    func confirmSettings() {
        gate.confirmSettings()
    }
}
