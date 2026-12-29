// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.lifecycle.awaitInstance
import androidx.camera.view.PreviewView
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import io.github.saanuregh.syncroh.messageOf
import java.util.concurrent.Executors
import kotlinx.coroutines.awaitCancellation

/** Shows the camera until [onCode] accepts the text of a QR code. */
@Composable
fun Scanner(modifier: Modifier, onProblem: (String) -> Unit, onCode: (String) -> Boolean) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val view = remember { PreviewView(context).apply { implementationMode = PreviewView.ImplementationMode.COMPATIBLE } }
    val found by rememberUpdatedState(onCode)
    val failed by rememberUpdatedState(onProblem)
    LaunchedEffect(owner) {
        val worker = Executors.newSingleThreadExecutor()
        var provider: ProcessCameraProvider? = null
        try {
            provider = ProcessCameraProvider.awaitInstance(context)
            val preview = Preview.Builder().build().apply { surfaceProvider = view.surfaceProvider }
            val analysis = ImageAnalysis.Builder().build()
            var done = false
            analysis.setAnalyzer(worker) { image ->
                val text = image.use(::codeIn)
                if (text != null) {
                    view.post { if (!done) done = found(text) }
                }
            }
            val back = CameraSelector.DEFAULT_BACK_CAMERA
            val camera = if (provider.hasCamera(back)) back else CameraSelector.DEFAULT_FRONT_CAMERA
            provider.bindToLifecycle(owner, camera, preview, analysis)
            awaitCancellation()
        } catch (error: Exception) {
            failed("The camera does not work: ${messageOf(error)}")
        } finally {
            provider?.unbindAll()
            worker.shutdown()
        }
    }
    AndroidView({ view }, modifier)
}

/** The text of the QR code in [image], if there is one. */
private fun codeIn(image: ImageProxy): String? {
    val brightness = image.planes[0]
    val bytes = ByteArray(brightness.buffer.remaining()).also(brightness.buffer::get)
    val rows = image.height
    val source = PlanarYUVLuminanceSource(
        bytes, brightness.rowStride, rows, 0, 0, minOf(image.width, brightness.rowStride), rows, false,
    )
    return codeIn(source)
}

/** Also reads light codes on a dark ground, as a terminal prints them. */
private fun codeIn(source: LuminanceSource): String? = read(source) ?: read(source.invert())

private fun read(source: LuminanceSource): String? = try {
    val hints = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
    )
    QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), hints).text
} catch (_: ReaderException) {
    null
}
