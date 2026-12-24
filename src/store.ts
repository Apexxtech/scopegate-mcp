import crypto from "node:crypto";
import type { AgentTask, Driver, ElicitationRequest, Trip, Vehicle } from "./types.ts";

/**
 * In-memory synthetic fleet & ops store (zero real client or personal data).
 * Swap with Prisma Postgres in production (`apps/api/prisma/schema.prisma`).
 */
export class SyntheticOpsStore {
  vehicles = new Map<string, Vehicle>();
  drivers = new Map<string, Driver>();
  trips = new Map<string, Trip>();
  tripsByIdempotencyKey = new Map<string, string>();
  elicitations = new Map<string, ElicitationRequest>();
  tasks = new Map<string, AgentTask>();
  stepResults = new Map<string, Record<string, unknown>>();

  constructor() {
    this.seed();
  }

  seed(): void {
    const vehicles: Vehicle[] = [
      { id: "veh-101", code: "DEMO-TRK-01", type: "TRUCK", status: "READY", location: "Depot North" },
      { id: "veh-102", code: "DEMO-TRK-02", type: "TRUCK", status: "READY", location: "Port Gate B" },
      { id: "veh-103", code: "DEMO-VAN-03", type: "VAN", status: "ON_TRIP", location: "Corridor East" },
      { id: "veh-104", code: "DEMO-PKP-04", type: "PICKUP", status: "READY", location: "Depot South" },
      { id: "veh-105", code: "DEMO-TRK-05", type: "TRUCK", status: "GROUNDED", location: "Workshop Bay 2" },
    ];
    vehicles.forEach((v) => this.vehicles.set(v.id, v));

    const drivers: Driver[] = [
      { id: "drv-01", name: "Alex Carter (Synthetic)", available: true },
      { id: "drv-02", name: "Nadia Okafor (Synthetic)", available: true },
      { id: "drv-03", name: "Samir Haddad (Synthetic)", available: false },
      { id: "drv-04", name: "Maya Patel (Synthetic)", available: true },
    ];
    drivers.forEach((d) => this.drivers.set(d.id, d));

    const initialTrip: Trip = {
      id: "trip-seed-001",
      vehicleId: "veh-103",
      driverId: "drv-03",
      route: "Depot North -> Hub East",
      status: "ASSIGNED",
      createdAt: "2026-12-24T08:00:00.000Z",
      createdByAgent: "system:seed",
      delegatedBy: "user:ops-seed",
    };
    this.trips.set(initialTrip.id, initialTrip);
  }

  bookTrip(input: {
    vehicleId: string;
    route: string;
    idempotencyKey?: string;
    agentId: string;
    delegatedBy: string;
  }): { trip: Trip; duplicate: boolean } {
    if (input.idempotencyKey && this.tripsByIdempotencyKey.has(input.idempotencyKey)) {
      const existing = this.trips.get(this.tripsByIdempotencyKey.get(input.idempotencyKey)!)!;
      return { trip: existing, duplicate: true };
    }

    const vehicle = this.vehicles.get(input.vehicleId);
    if (!vehicle) throw new Error(`Vehicle '${input.vehicleId}' not found.`);
    if (vehicle.status !== "READY") {
      throw new Error(`Vehicle '${vehicle.code}' is ${vehicle.status} and cannot be booked.`);
    }

    const trip: Trip = {
      id: `trip-${crypto.randomUUID().slice(0, 8)}`,
      vehicleId: vehicle.id,
      driverId: null,
      route: input.route,
      status: "BOOKED",
      idempotencyKey: input.idempotencyKey,
      createdAt: new Date().toISOString(),
      createdByAgent: input.agentId,
      delegatedBy: input.delegatedBy,
    };

    vehicle.status = "ON_TRIP";
    this.trips.set(trip.id, trip);
    if (input.idempotencyKey) {
      this.tripsByIdempotencyKey.set(input.idempotencyKey, trip.id);
    }
    return { trip, duplicate: false };
  }

  assignDriver(tripId: string, driverId: string): Trip {
    const trip = this.trips.get(tripId);
    if (!trip) throw new Error(`Trip '${tripId}' not found.`);
    if (trip.status === "CANCELLED") throw new Error(`Trip '${tripId}' is already CANCELLED.`);
    const driver = this.drivers.get(driverId);
    if (!driver) throw new Error(`Driver '${driverId}' not found.`);
    if (!driver.available) throw new Error(`Driver '${driver.name}' is currently unavailable.`);

    driver.available = false;
    trip.driverId = driver.id;
    trip.status = "ASSIGNED";
    return trip;
  }

  cancelTrip(tripId: string): Trip {
    const trip = this.trips.get(tripId);
    if (!trip) throw new Error(`Trip '${tripId}' not found.`);
    trip.status = "CANCELLED";

    const vehicle = this.vehicles.get(trip.vehicleId);
    if (vehicle && vehicle.status === "ON_TRIP") vehicle.status = "READY";
    if (trip.driverId) {
      const driver = this.drivers.get(trip.driverId);
      if (driver) driver.available = true;
    }
    return trip;
  }

  groundVehicle(vehicleId: string, _reason: string): Vehicle {
    const vehicle = this.vehicles.get(vehicleId);
    if (!vehicle) throw new Error(`Vehicle '${vehicleId}' not found.`);
    vehicle.status = "GROUNDED";
    return vehicle;
  }

  snapshot() {
    return {
      vehicles: [...this.vehicles.values()],
      drivers: [...this.drivers.values()],
      trips: [...this.trips.values()],
      pendingElicitations: [...this.elicitations.values()].filter((e) => e.status === "PENDING"),
      tasks: [...this.tasks.values()],
    };
  }
}
