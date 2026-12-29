// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import io.github.saanuregh.syncroh.Tone

/** The colours of the web UI (`crates/syncroh-node/src/ui/assets/app.css`), so both look alike. */
private val Dark = darkColorScheme(
    primary = Color(0xFF8FB0FF),
    onPrimary = Color(0xFF10162A),
    primaryContainer = Color(0xFF242B3D),
    onPrimaryContainer = Color(0xFFE1E4EA),
    secondaryContainer = Color(0xFF242B3D),
    onSecondaryContainer = Color(0xFFE1E4EA),
    background = Color(0xFF14161B),
    onBackground = Color(0xFFE1E4EA),
    surface = Color(0xFF14161B),
    onSurface = Color(0xFFE1E4EA),
    onSurfaceVariant = Color(0xFFA3A9B8),
    surfaceContainerLowest = Color(0xFF14161B),
    surfaceContainerLow = Color(0xFF1B1E26),
    surfaceContainer = Color(0xFF1B1E26),
    surfaceContainerHigh = Color(0xFF232731),
    surfaceContainerHighest = Color(0xFF232731),
    surfaceVariant = Color(0xFF232731),
    outline = Color(0xFF68708A),
    outlineVariant = Color(0xFF2A2E39),
    error = Color(0xFFFF93A4),
    onError = Color(0xFF2B0A12),
)

private val Light = lightColorScheme(
    primary = Color(0xFF2A51C7),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFDDE6FB),
    onPrimaryContainer = Color(0xFF1A1F2A),
    secondaryContainer = Color(0xFFDDE6FB),
    onSecondaryContainer = Color(0xFF1A1F2A),
    background = Color(0xFFF6F7F9),
    onBackground = Color(0xFF1A1F2A),
    surface = Color(0xFFF6F7F9),
    onSurface = Color(0xFF1A1F2A),
    onSurfaceVariant = Color(0xFF4F586A),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFE9ECF1),
    surfaceContainerHighest = Color(0xFFE9ECF1),
    surfaceVariant = Color(0xFFE9ECF1),
    outline = Color(0xFF848C9E),
    outlineVariant = Color(0xFFD9DCE4),
    error = Color(0xFFB0213A),
    onError = Color(0xFFFFFFFF),
)

/** The colours of states, which Material has no names for. */
@Immutable
data class StateColors(
    val good: Color,
    val warn: Color,
    val warnBackground: Color,
    val bad: Color,
    val badBackground: Color,
)

private val DarkStates = StateColors(
    good = Color(0xFF74D99A),
    warn = Color(0xFFF2C466),
    warnBackground = Color(0xFF3A2D10),
    bad = Color(0xFFFF93A4),
    badBackground = Color(0xFF44202A),
)

private val LightStates = StateColors(
    good = Color(0xFF156C3A),
    warn = Color(0xFF7D5200),
    warnBackground = Color(0xFFFBEAC0),
    bad = Color(0xFFB0213A),
    badBackground = Color(0xFFFBDCE1),
)

val LocalStateColors = staticCompositionLocalOf { LightStates }

/** The colour of a state's icon. */
@Composable
fun Tone.color(): Color = when (this) {
    Tone.GOOD -> LocalStateColors.current.good
    Tone.BUSY -> MaterialTheme.colorScheme.primary
    Tone.QUIET -> MaterialTheme.colorScheme.onSurfaceVariant
    Tone.NEEDS_YOU -> LocalStateColors.current.warn
    Tone.BROKEN -> LocalStateColors.current.bad
}

@Composable
fun SyncrohTheme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    val colors: ColorScheme = if (dark) Dark else Light
    CompositionLocalProvider(LocalStateColors provides if (dark) DarkStates else LightStates) {
        MaterialTheme(colorScheme = colors, content = content)
    }
}
