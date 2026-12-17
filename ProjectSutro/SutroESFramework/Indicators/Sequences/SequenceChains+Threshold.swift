//
//  SequenceChains+Threshold.swift
//  SutroESFramework
//
//  Created by Brandon Dalton on 12/9/26.
//

import Foundation


// MARK: - Threshold counts
extension SequenceChains {
    /// How many buckets a threshold's key counts its window in, each a sixteenth of the window wide.
    static let buckets = 16

    /// Count a threshold's match for the event's `by` key, and say whether the key's window holds the threshold's
    /// count (``SequenceProgram/threshold``).
    ///
    /// A key counts its matches in ``buckets`` buckets, each a sixteenth of the window wide, anchored at its first
    /// counted match, its origin. A match is counted in its bucket, whole widths after the origin rounded down, and
    /// the newest bucket held is the latest counted match's. The count for an event is the sum of every held bucket,
    /// the newest and the 15 before it, which span less than the window, so a tag always means that many matches
    /// within it. A burst that opens a key is always caught. Only a burst on a key that's already counting, spread
    /// over its oldest sixteenth, can be missed.
    ///
    /// - A match handed over late counts at its own time while its bucket is held, and is dropped once it isn't. The
    ///   matches after it are in the count too, so one that reaches the count late is tagged.
    /// - A match a whole window past the newest bucket starts the key's buckets over, anchored at it.
    /// - Once the count is reached, the key is forgotten. With `suppress`, it's kept, quiet: its matches, late ones
    ///   included, are dropped until `suppress` has passed since its latest, then it counts afresh.
    /// - A key goes once no event a lane may still hand over is within a window of its latest match, as an unordered
    ///   chain does (``SequenceStore/Mortality``), and a quiet key only once it would count again.
    ///
    /// Each bucket's count is capped at the threshold's, at most 1,000 (``IndicatorThreshold/Limits``), so it fits in
    /// 16 bits, and the 16 of them in the 32 bytes of a chain's step times. Their sum fits 16 bits too.
    ///
    /// - Parameters:
    ///   - keys: The event's keys.
    ///   - time: When it happened.
    ///   - capacity: The most keys to hold.
    ///   - program: The threshold.
    /// - Returns: Did the event's match reach the count?
    mutating func advanceThreshold(_ keys: EventKeys, at time: Double, capacity: Int,
                                   _ program: SequenceProgram) -> Bool {
        guard let threshold = program.threshold else { return false }
        let key = Key(hash: keys.by, step: 0), mortality = mortality(.threshold, program)
        var chain = waiting.live(at: key, mortality) ?? Chain(counting: time, by: keys.by)
        /// A quiet key's match from before its window passed only keeps the key's place in line.
        guard time >= chain.quietUntil else {
            waiting.keep(chain, under: key, capacity: capacity, mortality)
            return false
        }
        let width = program.within / Double(Self.buckets)
        var bucket = chain.bucket(of: time, width: width)
        let newest = chain.bucket(of: chain.last, width: width)
        if bucket >= newest + Self.buckets {
            (chain.first, chain.last, chain.counts, bucket) = (time, time, .zero, 0)
        } else if bucket > newest {
            for later in newest + 1...bucket { chain[bucket: later] = 0 }
            chain.last = time
        } else if bucket <= newest - Self.buckets {
            return false
        } else {
            chain.last = max(chain.last, time)
        }
        chain[bucket: bucket] = min(chain[bucket: bucket] + 1, UInt16(threshold.matches))
        /// The lanes hold exactly the buckets from the newest back 15, as moving the window zeroes the rest. Each is
        /// capped at 1,000, so the 16 of them can't wrap.
        guard Int(chain.counts.wrappedSum()) >= threshold.matches else {
            waiting.keep(chain, under: key, capacity: capacity, mortality)
            return false
        }
        guard let suppress = threshold.suppress else {
            waiting.remove(key)
            return true
        }
        /// Its latest counted match is this one or later.
        (chain.quietUntil, chain.counts) = (chain.last + suppress, .zero)
        waiting.keep(chain, under: key, capacity: capacity, mortality)
        return true
    }
}


// MARK: - A threshold's key
extension SequenceChains.Chain {
    /// A threshold's key that has counted nothing, its buckets anchored at a time.
    ///
    /// - Parameters:
    ///   - time: Its origin.
    ///   - by: Its `by` values' hash.
    init(counting time: Double, by: SequenceHash) {
        self.init(first: time, last: time, by: by)
        counts = .zero
        quietUntil = -.infinity
    }

    /// A threshold key's count in each of its ``SequenceChains/buckets`` buckets, kept in the bytes of ``times``,
    /// which only a sequence's chain uses.
    var counts: SIMD16<UInt16> {
        get { unsafeBitCast(times, to: SIMD16<UInt16>.self) }
        set { times = unsafeBitCast(newValue, to: SIMD8<Float>.self) }
    }

    /// When a quiet threshold key counts again: minus infinity until it's quiet. Kept in the bytes of ``events``,
    /// which only an unordered sequence's chain uses.
    var quietUntil: Double {
        get { unsafeBitCast(events, to: Double.self) }
        set { events = unsafeBitCast(newValue, to: SIMD8<UInt8>.self) }
    }

    /// A threshold key's count in a bucket. Each bucket is kept in the lane its index names modulo
    /// ``SequenceChains/buckets``, which its low bits give for a bucket before the origin too.
    ///
    /// - Parameter bucket: The bucket, by whole widths after ``first``.
    subscript(bucket bucket: Int) -> UInt16 {
        get { counts[bucket & (SequenceChains.buckets - 1)] }
        set { counts[bucket & (SequenceChains.buckets - 1)] = newValue }
    }

    /// The bucket of a threshold's key a time is in.
    ///
    /// - Parameters:
    ///   - time: The time. An event's is within a few thousand years of 2001, so its bucket fits an `Int`.
    ///   - width: The threshold's bucket width: a sixteenth of its window.
    /// - Returns: Whole widths from ``first`` to it, rounded down, so a time before ``first`` is in a negative one.
    func bucket(of time: Double, width: Double) -> Int {
        Int(((time - first) / width).rounded(.down))
    }
}
