use std::collections::{BTreeMap, BTreeSet};

use axvora_core::{ServiceDescriptor, ServiceId};
use axvora_db::{DatabaseCatalog, DatabaseId};

use crate::error::HostError;

pub(crate) fn validate_database_dependencies(
    descriptors: &[ServiceDescriptor],
    catalog: &DatabaseCatalog,
) -> Result<(), HostError> {
    for descriptor in descriptors {
        for dependency in &descriptor.databases {
            let id = DatabaseId::new(dependency.database.clone())?;
            if catalog.get(&id).is_none() && !dependency.optional {
                return Err(HostError::MissingDatabase {
                    service: descriptor.id.clone(),
                    database: dependency.database.clone(),
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn referenced_database_ids(
    descriptors: &[ServiceDescriptor],
    catalog: &DatabaseCatalog,
) -> Result<BTreeSet<DatabaseId>, HostError> {
    descriptors
        .iter()
        .flat_map(|descriptor| {
            descriptor
                .databases
                .iter()
                .map(move |dependency| (descriptor, dependency))
        })
        .filter_map(
            |(descriptor, dependency)| match DatabaseId::new(dependency.database.clone()) {
                Ok(id) if catalog.get(&id).is_some() => Some(Ok(id)),
                Ok(_) if dependency.optional => None,
                Ok(_) => Some(Err(HostError::MissingDatabase {
                    service: descriptor.id.clone(),
                    database: dependency.database.clone(),
                })),
                Err(error) => Some(Err(error.into())),
            },
        )
        .collect()
}

pub(crate) fn validate(
    descriptors: &[ServiceDescriptor],
    capabilities: &BTreeSet<String>,
) -> Result<Vec<usize>, HostError> {
    let mut by_id = BTreeMap::new();
    for (index, descriptor) in descriptors.iter().enumerate() {
        if by_id.insert(descriptor.id.clone(), index).is_some() {
            return Err(HostError::DuplicateService(descriptor.id.clone()));
        }
    }
    for descriptor in descriptors {
        for capability in &descriptor.required_capabilities {
            if !capabilities.contains(capability) {
                return Err(HostError::MissingCapability {
                    service: descriptor.id.clone(),
                    capability: capability.clone(),
                });
            }
        }
        for dependency in &descriptor.dependencies {
            if !by_id.contains_key(&dependency.service) && !dependency.optional {
                return Err(HostError::MissingService {
                    service: descriptor.id.clone(),
                    dependency: dependency.service.clone(),
                });
            }
        }
    }
    validate_routes(descriptors)?;

    let mut remaining = descriptors
        .iter()
        .map(|d| {
            d.dependencies
                .iter()
                .filter(|dep| by_id.contains_key(&dep.service))
                .count()
        })
        .collect::<Vec<_>>();
    let mut dependents = vec![Vec::new(); descriptors.len()];
    for (index, descriptor) in descriptors.iter().enumerate() {
        for dependency in &descriptor.dependencies {
            if let Some(dep_index) = by_id.get(&dependency.service) {
                dependents[*dep_index].push(index);
            }
        }
    }
    let mut ready = (0..descriptors.len())
        .filter(|index| remaining[*index] == 0)
        .collect::<BTreeSet<_>>();
    let mut order = Vec::with_capacity(descriptors.len());
    while let Some(index) = ready.pop_first() {
        order.push(index);
        for dependent in &dependents[index] {
            remaining[*dependent] -= 1;
            if remaining[*dependent] == 0 {
                ready.insert(*dependent);
            }
        }
    }
    if order.len() != descriptors.len() {
        let cycle = find_cycle_path(&remaining, &dependents)
            .map(|path| {
                path.into_iter()
                    .map(|index| descriptors[index].id.to_string())
                    .collect::<Vec<_>>()
                    .join(" -> ")
            })
            .unwrap_or_else(|| "cycle path unavailable".to_owned());
        return Err(HostError::DependencyCycle(cycle));
    }
    Ok(order)
}

fn find_cycle_path(remaining: &[usize], dependents: &[Vec<usize>]) -> Option<Vec<usize>> {
    let mut states = vec![0_u8; remaining.len()];
    let mut path = Vec::new();
    let mut stack = Vec::<(usize, usize)>::new();

    for start in 0..remaining.len() {
        if remaining[start] == 0 || states[start] != 0 {
            continue;
        }
        states[start] = 1;
        path.push(start);
        stack.push((start, 0));

        while let Some((node, next_neighbor)) = stack.last_mut() {
            let node = *node;
            while *next_neighbor < dependents[node].len()
                && remaining[dependents[node][*next_neighbor]] == 0
            {
                *next_neighbor += 1;
            }
            if *next_neighbor == dependents[node].len() {
                states[node] = 2;
                stack.pop();
                path.pop();
                continue;
            }

            let neighbor = dependents[node][*next_neighbor];
            *next_neighbor += 1;
            match states[neighbor] {
                0 => {
                    states[neighbor] = 1;
                    path.push(neighbor);
                    stack.push((neighbor, 0));
                }
                1 => {
                    let position = path.iter().position(|index| *index == neighbor)?;
                    let mut cycle = path[position..].to_vec();
                    cycle.push(neighbor);
                    return Some(cycle);
                }
                _ => {}
            }
        }
    }
    None
}

/// Validates service metadata and returns identifiers in dependency startup order.
pub fn validate_service_graph(
    descriptors: &[ServiceDescriptor],
    capabilities: &BTreeSet<String>,
) -> Result<Vec<ServiceId>, HostError> {
    validate(descriptors, capabilities).map(|indices| {
        indices
            .into_iter()
            .map(|index| descriptors[index].id.clone())
            .collect()
    })
}

pub(crate) fn validate_routes(descriptors: &[ServiceDescriptor]) -> Result<(), HostError> {
    crate::openapi::openapi_document("", descriptors).map(|_| ())
}
