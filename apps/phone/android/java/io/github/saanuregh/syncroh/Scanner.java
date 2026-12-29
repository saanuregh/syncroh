// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.annotation.SuppressLint;
import android.content.Context;
import android.graphics.Matrix;
import android.graphics.SurfaceTexture;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.OutputConfiguration;
import android.hardware.camera2.params.SessionConfiguration;
import android.media.Image;
import android.media.ImageReader;
import android.graphics.ImageFormat;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Size;
import android.view.Surface;
import android.view.TextureView;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;

/** Shows the camera and reads the QR codes it sees, for as long as it is on the screen. */
@SuppressLint("ViewConstructor") // Only the app's Rust code makes one.
final class Scanner extends TextureView implements TextureView.SurfaceTextureListener {
    private final long id;
    private HandlerThread thread;
    private Handler handler;
    private CameraDevice camera;
    private ImageReader images;
    private Size size;

    Scanner(Context context, long id) {
        super(context);
        this.id = id;
        setSurfaceTextureListener(this);
    }

    @Override
    public void onSurfaceTextureAvailable(SurfaceTexture texture, int width, int height) {
        thread = new HandlerThread("syncroh-scanner");
        thread.start();
        handler = new Handler(thread.getLooper());
        try {
            open(texture);
            fill(width, height);
        } catch (CameraAccessException | RuntimeException error) {
            failed(error.getMessage());
        }
    }

    @Override
    public void onSurfaceTextureSizeChanged(SurfaceTexture texture, int width, int height) {
        fill(width, height);
    }

    @Override
    public boolean onSurfaceTextureDestroyed(SurfaceTexture texture) {
        close();
        return true;
    }

    @Override
    public void onSurfaceTextureUpdated(SurfaceTexture texture) {}

    void close() {
        if (handler == null) return;
        // On the camera's own thread, which may be opening it now.
        handler.post(() -> {
            if (camera != null) camera.close();
            if (images != null) images.close();
            camera = null;
            images = null;
        });
        thread.quitSafely();
        handler = null;
    }

    @SuppressLint("MissingPermission") // The app asks before it shows this.
    private void open(SurfaceTexture texture) throws CameraAccessException {
        CameraManager manager = getContext().getSystemService(CameraManager.class);
        String[] cameras = manager.getCameraIdList();
        if (cameras.length == 0) throw new IllegalStateException("this phone has none");
        String chosen = cameras[0];
        for (String one : cameras) {
            Integer facing = manager.getCameraCharacteristics(one).get(CameraCharacteristics.LENS_FACING);
            if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                chosen = one;
                break;
            }
        }
        size = sizeOf(manager.getCameraCharacteristics(chosen));
        texture.setDefaultBufferSize(size.getWidth(), size.getHeight());
        Surface preview = new Surface(texture);
        images = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.YUV_420_888, 2);
        images.setOnImageAvailableListener(this::read, handler);
        Surface codes = images.getSurface();
        manager.openCamera(chosen, new CameraDevice.StateCallback() {
            @Override
            public void onOpened(CameraDevice opened) {
                camera = opened;
                try {
                    show(opened, preview, codes);
                } catch (CameraAccessException | RuntimeException error) {
                    failed(error.getMessage());
                }
            }

            @Override
            public void onDisconnected(CameraDevice lost) {
                lost.close();
                camera = null;
            }

            @Override
            public void onError(CameraDevice broken, int code) {
                onDisconnected(broken);
                failed("error " + code);
            }
        }, handler);
    }

    /** The size nearest to 1280 x 720, which is enough for a code and quick to read. */
    private static Size sizeOf(CameraCharacteristics camera) {
        Size best = null;
        int wanted = 1280 * 720;
        for (Size one : camera.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
                .getOutputSizes(ImageFormat.YUV_420_888)) {
            int off = Math.abs(one.getWidth() * one.getHeight() - wanted);
            if (best == null || off < Math.abs(best.getWidth() * best.getHeight() - wanted)) best = one;
        }
        return best;
    }

    private void show(CameraDevice opened, Surface preview, Surface codes) throws CameraAccessException {
        CaptureRequest.Builder request = opened.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
        request.addTarget(preview);
        request.addTarget(codes);
        request.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
        opened.createCaptureSession(new SessionConfiguration(
                SessionConfiguration.SESSION_REGULAR,
                List.of(new OutputConfiguration(preview), new OutputConfiguration(codes)),
                handler::post,
                new CameraCaptureSession.StateCallback() {
                    @Override
                    public void onConfigured(CameraCaptureSession session) {
                        try {
                            session.setRepeatingRequest(request.build(), null, handler);
                        } catch (CameraAccessException | IllegalStateException error) {
                            // The screen closed meanwhile.
                            if (camera != null) failed(error.getMessage());
                        }
                    }

                    @Override
                    public void onConfigureFailed(CameraCaptureSession session) {
                        failed("it does not support this size");
                    }
                }));
    }

    /** Fills the view with the picture, which the system stretches to it, without stretching it. */
    private void fill(int width, int height) {
        if (size == null || width == 0 || height == 0) return;
        // The sensor is turned by 90 degrees to an upright phone.
        boolean upright = height >= width || getResources().getConfiguration().orientation == 1;
        float picture = upright
                ? (float) size.getHeight() / size.getWidth()
                : (float) size.getWidth() / size.getHeight();
        float view = (float) width / height;
        Matrix matrix = new Matrix();
        if (picture < view) matrix.setScale(1, view / picture, width / 2f, height / 2f);
        else matrix.setScale(picture / view, 1, width / 2f, height / 2f);
        setTransform(matrix);
    }

    private void read(ImageReader reader) {
        try (Image image = reader.acquireLatestImage()) {
            if (image == null) return;
            Image.Plane brightness = image.getPlanes()[0];
            ByteBuffer buffer = brightness.getBuffer();
            byte[] bytes = new byte[buffer.remaining()];
            buffer.get(bytes);
            int stride = brightness.getRowStride();
            LuminanceSource source = new PlanarYUVLuminanceSource(
                    bytes, stride, image.getHeight(), 0, 0,
                    Math.min(image.getWidth(), stride), image.getHeight(), false);
            String text = decode(source);
            // Also light codes on a dark ground, as a terminal prints them.
            if (text == null) text = decode(source.invert());
            if (text != null) nativeFound(id, text);
        }
    }

    private static String decode(LuminanceSource source) {
        Map<DecodeHintType, Object> hints = Map.of(
                DecodeHintType.POSSIBLE_FORMATS, List.of(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER, true);
        try {
            return new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(source)), hints).getText();
        } catch (ReaderException error) {
            return null;
        }
    }

    private void failed(String why) {
        nativeFailed(id, why == null ? "it does not answer" : why);
    }

    private static native void nativeFound(long id, String text);

    private static native void nativeFailed(long id, String why);
}
