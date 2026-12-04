package org.kysecurity.notes.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class OrderKeyTest {
    @Test
    fun generatesStrictlyOrderedKeys() {
        val first = OrderKey.between(null, null)
        assertTrue(OrderKey.isValid(first))
        val second = OrderKey.between(first, null)
        val beforeFirst = OrderKey.between(null, first)
        val middle = OrderKey.between(first, second)
        assertTrue(beforeFirst < first)
        assertTrue(first < middle)
        assertTrue(middle < second)
        assertTrue(OrderKey.isValid(beforeFirst))
        assertTrue(OrderKey.isValid(middle))
        assertTrue(OrderKey.isValid(second))
    }

    @Test
    fun validatesKeyShapeAndOrder() {
        assertFalse(OrderKey.isValid(""))
        assertFalse(OrderKey.isValid("a0"))
        assertFalse(OrderKey.isValid("A"))
        assertTrue(OrderKey.isValid("a1"))
        assertThrows(IllegalArgumentException::class.java) {
            OrderKey.between("b", "a")
        }
        assertThrows(IllegalArgumentException::class.java) {
            OrderKey.between("a", "a")
        }
    }
}
