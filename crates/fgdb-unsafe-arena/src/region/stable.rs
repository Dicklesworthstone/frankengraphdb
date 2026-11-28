//! Stable typed storage for a region block. Each buffer owns exactly the
//! initialized prefix `0..len`; only that prefix may be observed or dropped.

use super::{Layout, NonNull, PrivateRegionAllocator, RegionVecError};
use core::{marker::PhantomData, mem, ptr, slice};

// Drop the block after element destructors, including during unwinding.
// The enclosing RegionVec separately owns the lease that guards finalization.
struct Block<'region, T> {
    allocator: PrivateRegionAllocator<'region>,
    ptr: NonNull<T>,
    capacity: usize,
    // Model ownership of T for drop checking and auto traits, as Vec does.
    _owns: PhantomData<T>,
}

impl<T> Drop for Block<'_, T> {
    fn drop(&mut self) {
        if self.capacity != 0 && mem::size_of::<T>() != 0 {
            let layout = Layout::array::<T>(self.capacity).expect("previously allocated layout");
            self.allocator.release_block(self.ptr.cast(), layout);
        }
    }
}

pub(super) struct StableBuffer<'region, T> {
    block: Block<'region, T>,
    len: usize,
}

impl<'region, T> StableBuffer<'region, T> {
    pub(super) fn new_in(allocator: PrivateRegionAllocator<'region>) -> Self {
        Self {
            block: Block {
                allocator,
                ptr: NonNull::dangling(),
                _owns: PhantomData,
                capacity: if mem::size_of::<T>() == 0 {
                    usize::MAX
                } else {
                    0
                },
            },
            len: 0,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn capacity(&self) -> usize {
        self.block.capacity
    }

    pub(super) fn reserve(&mut self, additional: usize, exact: bool) -> Result<(), RegionVecError> {
        let needed = self
            .len
            .checked_add(additional)
            .ok_or(RegionVecError::CapacityOverflow)?;
        if needed <= self.capacity() {
            return Ok(());
        }
        // Match std Vec's amortized growth so both backends request the same
        // layouts and face the same live-byte and resident-byte admission.
        let capacity = if exact {
            needed
        } else {
            let minimum = match mem::size_of::<T>() {
                1 => 8,
                2..=1024 => 4,
                _ => 1,
            };
            needed.max(self.capacity() * 2).max(minimum)
        };
        let layout = Layout::array::<T>(capacity).map_err(|_| RegionVecError::CapacityOverflow)?;
        let allocator = self.block.allocator;
        let ptr = allocator
            .allocate_block(layout)
            .map_err(RegionVecError::Arena)?
            .cast();
        // Admit the whole new block while the old one is still charged. A
        // refusal above leaves the original allocation and its elements live.
        let mut replacement = Self {
            block: Block {
                allocator,
                ptr,
                capacity,
                _owns: PhantomData,
            },
            len: 0,
        };
        replacement.append(self);
        mem::swap(self, &mut replacement);
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn as_slice(&self) -> &[T] {
        // SAFETY: 0..len is initialized, fits one aligned live block, and
        // remains shared for this borrow. Empty and ZST pointers are aligned.
        unsafe { slice::from_raw_parts(self.block.ptr.as_ptr(), self.len) }
    }

    #[allow(unsafe_code)]
    pub(super) fn as_mut_slice(&mut self) -> &mut [T] {
        // SAFETY: same initialized prefix as as_slice. The buffer owns this
        // disjoint block and the mutable borrow excludes other element views.
        unsafe { slice::from_raw_parts_mut(self.block.ptr.as_ptr(), self.len) }
    }

    #[allow(unsafe_code)]
    pub(super) fn push(&mut self, value: T) {
        assert!(self.len < self.capacity());
        // SAFETY: the first spare slot is aligned and writable. Writing moves
        // value without reading or dropping the slot's previous contents.
        unsafe { self.block.ptr.as_ptr().add(self.len).write(value) };
        self.len += 1;
    }

    #[allow(unsafe_code)]
    pub(super) fn pop(&mut self) -> Option<T> {
        self.len = self.len.checked_sub(1)?;
        // SAFETY: the former last element was initialized. Its slot is now
        // outside the prefix, so ownership moves to the caller exactly once.
        Some(unsafe { self.block.ptr.as_ptr().add(self.len).read() })
    }

    #[allow(unsafe_code)]
    pub(super) fn append(&mut self, other: &mut Self) {
        let count = other.len;
        assert!(count <= self.capacity() - self.len);
        // SAFETY: the two owned blocks are disjoint. The source prefix is
        // initialized and the destination has count spare slots. For ZSTs
        // both aligned dangling pointers cover zero bytes. No code can unwind
        // between the copy and transferring ownership of these count values.
        unsafe {
            ptr::copy_nonoverlapping(
                other.block.ptr.as_ptr(),
                self.block.ptr.as_ptr().add(self.len),
                count,
            );
        }
        other.len = 0;
        self.len += count;
    }

    #[allow(unsafe_code)]
    pub(super) fn truncate(&mut self, len: usize) {
        if len >= self.len {
            return;
        }
        let count = self.len - len;
        self.len = len;
        // SAFETY: the removed tail was initialized and is now excluded from
        // the prefix even if a destructor panics. Slice drop glue visits the
        // remaining tail during unwind. No region borrow spans user code.
        unsafe {
            ptr::drop_in_place(ptr::slice_from_raw_parts_mut(
                self.block.ptr.as_ptr().add(len),
                count,
            ));
        }
    }

    pub(super) fn insert(&mut self, index: usize, value: T) {
        assert!(index <= self.len);
        self.push(value);
        self.as_mut_slice()[index..].rotate_right(1);
    }

    pub(super) fn remove(&mut self, index: usize) -> T {
        assert!(index < self.len);
        self.as_mut_slice()[index..].rotate_left(1);
        self.pop().expect("removed element is last")
    }

    pub(super) fn swap_remove(&mut self, index: usize) -> T {
        let last = self
            .len
            .checked_sub(1)
            .expect("swap_remove on empty vector");
        self.as_mut_slice().swap(index, last);
        self.pop().expect("removed element is last")
    }
}

impl<T> Drop for StableBuffer<'_, T> {
    fn drop(&mut self) {
        self.truncate(0);
    }
}
