//! Deterministic in-memory relationship tuple store ([`TupleStore`]) and read-only
//! point-in-time abstraction ([`SnapshotView`]) with monotonic [`Zookie`] revision tracking.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::IdError;
use crate::id::{ObjectRef, RelationName, SubjectRef, TupleKey, TypeName, Zookie};

/// Read-only point-in-time snapshot of relationship tuples paired with a monotonic causal
/// [`Zookie`].
///
/// Hosts backed by SQLite, Postgres, or key-value stores can implement this trait directly over a
/// read transaction without copying tuples into [`TupleStore`].
pub trait SnapshotView {
    /// Returns the store-wide causal revision token of this snapshot.
    fn revision(&self) -> Zookie;

    /// Returns the most recent causal revision token affecting `object`, if recorded.
    fn object_zookie(&self, object: &ObjectRef) -> Option<Zookie>;

    /// Returns `true` if `tuple` is present in this snapshot.
    fn contains(&self, tuple: &TupleKey) -> bool;

    /// Returns all subjects directly bound to `(object, relation)` in deterministic canonical
    /// order.
    fn subjects_for(&self, object: &ObjectRef, relation: &RelationName) -> Vec<SubjectRef>;

    /// Returns all distinct [`ObjectRef`] values of type `object_type` appearing as tuple objects
    /// in deterministic canonical order.
    fn objects_of_type(&self, object_type: &TypeName) -> Vec<ObjectRef>;
}

impl<T: SnapshotView + ?Sized> SnapshotView for &T {
    fn revision(&self) -> Zookie {
        (*self).revision()
    }

    fn object_zookie(&self, object: &ObjectRef) -> Option<Zookie> {
        (*self).object_zookie(object)
    }

    fn contains(&self, tuple: &TupleKey) -> bool {
        (*self).contains(tuple)
    }

    fn subjects_for(&self, object: &ObjectRef, relation: &RelationName) -> Vec<SubjectRef> {
        (*self).subjects_for(object, relation)
    }

    fn objects_of_type(&self, object_type: &TypeName) -> Vec<ObjectRef> {
        (*self).objects_of_type(object_type)
    }
}

/// Deterministic, serializable, zero-I/O in-memory store of relationship [`TupleKey`] values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TupleStore {
    tuples: BTreeSet<TupleKey>,
    revision: Zookie,
    object_zookies: BTreeMap<ObjectRef, Zookie>,
}

impl TupleStore {
    /// Creates an empty [`TupleStore`] at [`Zookie::ZERO`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tuples: BTreeSet::new(),
            revision: Zookie::ZERO,
            object_zookies: BTreeMap::new(),
        }
    }

    /// Returns the number of stored relationship tuples.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tuples.len()
    }

    /// Returns `true` if the store holds zero tuples.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tuples.is_empty()
    }

    /// Returns a sorted read-only reference to all stored tuples.
    #[must_use]
    pub const fn tuples(&self) -> &BTreeSet<TupleKey> {
        &self.tuples
    }

    /// Atomically applies `deletes` then `adds` and advances the store [`Zookie`] by `+1` whenever
    /// the effective tuple set changes.
    ///
    /// If `adds` and `deletes` produce no net change to the stored tuple set, the store is left
    /// untouched and its existing [`Zookie`] is returned without incrementing.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::ZookieOverflow`] without mutating any state if incrementing the revision
    /// would overflow `u64::MAX`.
    pub fn write(
        &mut self,
        adds: impl IntoIterator<Item = TupleKey>,
        deletes: impl IntoIterator<Item = TupleKey>,
    ) -> Result<Zookie, IdError> {
        let delete_set: BTreeSet<TupleKey> = deletes.into_iter().collect();
        let add_set: BTreeSet<TupleKey> = adds.into_iter().collect();

        let effective_deletes: Vec<TupleKey> = delete_set
            .iter()
            .filter(|t| !add_set.contains(*t) && self.tuples.contains(*t))
            .cloned()
            .collect();
        let effective_adds: Vec<TupleKey> = add_set
            .into_iter()
            .filter(|t| !self.tuples.contains(t))
            .collect();

        if effective_deletes.is_empty() && effective_adds.is_empty() {
            return Ok(self.revision);
        }

        let next_rev = self.revision.next()?;
        let mut touched_objects = BTreeSet::new();

        for tuple in effective_deletes {
            touched_objects.insert(tuple.object.clone());
            self.tuples.remove(&tuple);
        }
        for tuple in effective_adds {
            touched_objects.insert(tuple.object.clone());
            self.tuples.insert(tuple);
        }

        self.revision = next_rev;
        for object in touched_objects {
            self.object_zookies.insert(object, next_rev);
        }

        Ok(next_rev)
    }

    /// Atomically adds a single tuple via [`TupleStore::write`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError::ZookieOverflow`] without mutating any state if the revision overflows.
    pub fn add(&mut self, tuple: TupleKey) -> Result<Zookie, IdError> {
        self.write([tuple], [])
    }

    /// Atomically deletes a single tuple via [`TupleStore::write`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError::ZookieOverflow`] without mutating any state if the revision overflows.
    pub fn delete(&mut self, tuple: &TupleKey) -> Result<Zookie, IdError> {
        self.write([], [tuple.clone()])
    }

    /// Atomically removes all tuples whose `object` equals the supplied [`ObjectRef`], returning
    /// `(removed_count, new_revision)`.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::ZookieOverflow`] without mutating any state if the revision overflows.
    pub fn remove_all_for_object(
        &mut self,
        object: &ObjectRef,
    ) -> Result<(usize, Zookie), IdError> {
        let targets: Vec<TupleKey> = self
            .tuples
            .iter()
            .filter(|t| &t.object == object)
            .cloned()
            .collect();
        let count = targets.len();
        if count == 0 {
            return Ok((0, self.revision));
        }

        let next_rev = self.revision.next()?;
        for tuple in targets {
            self.tuples.remove(&tuple);
        }
        self.revision = next_rev;
        self.object_zookies.insert(object.clone(), next_rev);
        Ok((count, next_rev))
    }
}

impl SnapshotView for TupleStore {
    fn revision(&self) -> Zookie {
        self.revision
    }

    fn object_zookie(&self, object: &ObjectRef) -> Option<Zookie> {
        self.object_zookies.get(object).copied()
    }

    fn contains(&self, tuple: &TupleKey) -> bool {
        self.tuples.contains(tuple)
    }

    fn subjects_for(&self, object: &ObjectRef, relation: &RelationName) -> Vec<SubjectRef> {
        self.tuples
            .iter()
            .filter(|t| &t.object == object && &t.relation == relation)
            .map(|t| t.subject.clone())
            .collect()
    }

    fn objects_of_type(&self, object_type: &TypeName) -> Vec<ObjectRef> {
        let mut out = Vec::new();
        for tuple in &self.tuples {
            if &tuple.object.ty == object_type && out.last() != Some(&tuple.object) {
                out.push(tuple.object.clone());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuple(s: &str) -> TupleKey {
        TupleKey::parse(s).unwrap()
    }

    #[test]
    fn atomic_write_noop_and_object_zookies() {
        let mut store = TupleStore::new();
        assert_eq!(store.revision(), Zookie::ZERO);

        let t1 = tuple("document:a#viewer@user:alice");
        let t2 = tuple("document:a#viewer@user:bob");
        let t3 = tuple("document:b#viewer@user:carol");
        let doc_a = ObjectRef::parse("document:a").unwrap();
        let doc_b = ObjectRef::parse("document:b").unwrap();

        let z1 = store
            .write([t1.clone(), t2.clone(), t3.clone()], [])
            .unwrap();
        assert_eq!(z1, Zookie::FIRST);
        assert_eq!(store.len(), 3);
        assert_eq!(store.object_zookie(&doc_a), Some(z1));
        assert_eq!(store.object_zookie(&doc_b), Some(z1));

        // Duplicate insert is a no-op and does not advance Zookie.
        let z_noop = store.add(t1.clone()).unwrap();
        assert_eq!(z_noop, z1);

        // Deleting a non-existent tuple is also a no-op.
        let absent = tuple("document:a#viewer@user:nobody");
        assert_eq!(store.delete(&absent).unwrap(), z1);

        // Deleting t1 while adding t4 advances revision and updates only doc_a.
        let t4 = tuple("document:a#editor@user:dave");
        let z2 = store.write([t4], [t1.clone()]).unwrap();
        assert_eq!(z2, Zookie::new(2));
        assert!(!store.contains(&t1));
        assert_eq!(store.object_zookie(&doc_a), Some(z2));
        assert_eq!(store.object_zookie(&doc_b), Some(z1));

        // Delete + add of the same tuple in one batch keeps it present (no-op if already present).
        assert_eq!(store.write([t2.clone()], [t2.clone()]).unwrap(), z2);
        assert!(store.contains(&t2));

        // Removing all tuples for doc_a advances revision once and removes only doc_a's tuples.
        let (removed, z3) = store.remove_all_for_object(&doc_a).unwrap();
        assert_eq!(removed, 2);
        assert_eq!(z3, Zookie::new(3));
        assert_eq!(store.object_zookie(&doc_a), Some(z3));
        assert_eq!(store.len(), 1);
        assert!(store.contains(&t3));
    }

    #[test]
    fn zookie_overflow_is_atomic() {
        let mut store = TupleStore::new();
        let t1 = tuple("document:a#viewer@user:alice");
        store.add(t1.clone()).unwrap();
        store.revision = Zookie::new(u64::MAX);

        let t2 = tuple("document:a#viewer@user:bob");
        assert_eq!(
            store.add(t2.clone()),
            Err(IdError::ZookieOverflow {
                current: Zookie::new(u64::MAX)
            })
        );
        assert!(!store.contains(&t2));
        assert!(store.contains(&t1));
    }

    #[test]
    fn snapshot_view_returns_deterministic_sorted_results() {
        let mut store = TupleStore::new();
        store
            .write(
                [
                    tuple("document:z#viewer@user:bob"),
                    tuple("document:a#viewer@user:zoe"),
                    tuple("document:a#viewer@user:alice"),
                    tuple("folder:root#viewer@user:admin"),
                ],
                [],
            )
            .unwrap();

        let doc_a = ObjectRef::parse("document:a").unwrap();
        let viewer = RelationName::new("viewer").unwrap();
        let subjects = store.subjects_for(&doc_a, &viewer);
        assert_eq!(
            subjects,
            vec![
                SubjectRef::direct("user", "alice").unwrap(),
                SubjectRef::direct("user", "zoe").unwrap(),
            ]
        );

        let docs = store.objects_of_type(&TypeName::new("document").unwrap());
        assert_eq!(
            docs,
            vec![
                ObjectRef::parse("document:a").unwrap(),
                ObjectRef::parse("document:z").unwrap(),
            ]
        );
    }
}
