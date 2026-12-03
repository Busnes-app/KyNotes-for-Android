package org.kysecurity.notes.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThemesTest {
    @Test
    fun brandPalettesMatchKyUiCatalog() {
        val krotri = Themes.pairsForBrand("krotri")
        assertEquals(6, krotri.size)
        assertTrue(krotri.any { it.id == "heather-pair" })
        assertFalse(krotri.any { it.id == "busnes-pair" })
        assertEquals("heather-pair", Themes.defaultPairId("krotri"))

        val ky = Themes.pairsForBrand("ky")
        assertEquals(6, ky.size)
        assertTrue(ky.any { it.id == "busnes-pair" })
        assertFalse(ky.any { it.id == "heather-pair" })
        assertEquals("busnes-pair", Themes.defaultPairId("ky"))
    }

    @Test
    fun resolvesHeatherAndBusnesValuesVerbatim() {
        val heatherLight = Themes.resolve(ThemeSelection("heather-pair", ThemeMode.LIGHT), systemDark = true, brandProfile = "krotri")
        assertEquals(0xFFF3F4F7L, heatherLight.bg)
        assertEquals(0xFF5B4482L, heatherLight.accent)

        val heatherDark = Themes.resolve(ThemeSelection("heather-pair", ThemeMode.DARK), systemDark = false, brandProfile = "krotri")
        assertEquals(0xFF1E212BL, heatherDark.bg)
        assertEquals(0xFFBAA6E3L, heatherDark.accent)

        val busnesLight = Themes.resolve(ThemeSelection("busnes-pair", ThemeMode.LIGHT), systemDark = true, brandProfile = "ky")
        assertEquals(0xFFF8F6F0L, busnesLight.bg)
        assertEquals(0xFFBF3F18L, busnesLight.accent)

        val busnesDark = Themes.resolve(ThemeSelection("busnes-pair", ThemeMode.DARK), systemDark = false, brandProfile = "ky")
        assertEquals(0xFF182326L, busnesDark.bg)
        assertEquals(0xFFF5865FL, busnesDark.accent)
    }

    @Test
    fun unknownPairFallsBackToBrandDefault() {
        assertEquals("heather-pair", Themes.pair("removed-theme", "krotri").id)
        assertEquals("busnes-pair", Themes.pair("removed-theme", "ky").id)
        assertEquals("heather-pair", Themes.pair("busnes-pair", "krotri").id)
        assertEquals("busnes-pair", Themes.pair("heather-pair", "ky").id)
    }
}
