// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.annotation.SuppressLint;
import android.content.Context;
import android.graphics.Matrix;
import android.graphics.RectF;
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
    /** The camera while it is open or being opened. Main thread only. */
    private Session session;

    Scanner(Context context, long id) {
        super(context);
        this.id = id;
        setSurfaceTextureListener(this);
    }

    @Override
    public void onSurfaceTextureAvailable(SurfaceTexture texture, int width, int height) {
        if (getWindowVisibility() == VISIBLE) open();
    }

    /** Android takes the camera from an app that is not on the screen. */
    @Override
    protected void onWindowVisibilityChanged(int visibility) {
        super.onWindowVisibilityChanged(visibility);
        if (visibility != VISIBLE) close();
        else if (isAvailable()) open();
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

    private void open() {
        if (session != null) return;
        try {
            session = new Session(getContext().getSystemService(CameraManager.class), getSurfaceTexture());
            fill(getWidth(), getHeight());
        } catch (CameraAccessException | RuntimeException error) {
            failed(error.getMessage());
        }
    }

    private void close() {
        if (session != null) session.close();
        session = null;
    }

    /**
     * Fills the view with the picture, upright and not stretched. The system stretches it to the
     * view, turned as for an upright phone, whose sensor lies on its side.
     */
    private void fill(int width, int height) {
        if (session == null || width == 0 || height == 0) return;
        Size size = session.size;
        int turned = getDisplay().getRotation();
        boolean onItsSide = turned == Surface.ROTATION_90 || turned == Surface.ROTATION_270;
        RectF view = new RectF(0, 0, width, height);
        RectF picture = new RectF(0, 0, size.getHeight(), size.getWidth());
        picture.offset(view.centerX() - picture.centerX(), view.centerY() - picture.centerY());
        float scale = onItsSide
                ? Math.max((float) height / size.getHeight(), (float) width / size.getWidth())
                : Math.max((float) width / size.getHeight(), (float) height / size.getWidth());
        Matrix matrix = new Matrix();
        matrix.setRectToRect(view, picture, Matrix.ScaleToFit.FILL);
        matrix.postScale(scale, scale, view.centerX(), view.centerY());
        matrix.postRotate(-90 * turned, view.centerX(), view.centerY());
        setTransform(matrix);
    }

    private void failed(String why) {
        nativeFailed(id, why == null ? "it does not answer" : why);
    }

    /** One opened camera with a thread of its own, on which all but its start and end happens. */
    private final class Session extends CameraDevice.StateCallback {
        final Size size;
        private final HandlerThread thread = new HandlerThread("syncroh-scanner");
        private final Handler handler;
        private final Surface preview;
        private final ImageReader images;
        private CameraDevice camera;
        private volatile boolean closed;

        @SuppressLint("MissingPermission") // The app asks before it shows this.
        Session(CameraManager manager, SurfaceTexture texture) throws CameraAccessException {
            String chosen = backCamera(manager);
            size = sizeOf(manager.getCameraCharacteristics(chosen));
            texture.setDefaultBufferSize(size.getWidth(), size.getHeight());
            preview = new Surface(texture);
            images = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.YUV_420_888, 2);
            thread.start();
            handler = new Handler(thread.getLooper());
            images.setOnImageAvailableListener(this::read, handler);
            try {
                manager.openCamera(chosen, this, handler);
            } catch (CameraAccessException | RuntimeException error) {
                close();
                throw error;
            }
        }

        void close() {
            closed = true;
            // On the camera's own thread, which may be opening it now.
            handler.post(this::release);
            thread.quitSafely();
        }

        private void release() {
            if (camera != null) camera.close();
            camera = null;
            images.close();
            preview.release();
        }

        @Override
        public void onOpened(CameraDevice opened) {
            if (closed) {
                opened.close();
                return;
            }
            camera = opened;
            try {
                show();
            } catch (CameraAccessException | RuntimeException error) {
                broken(error.getMessage());
            }
        }

        @Override
        public void onDisconnected(CameraDevice lost) {
            lost.close();
            broken("another app took it");
        }

        @Override
        public void onError(CameraDevice failing, int code) {
            failing.close();
            broken("error " + code);
        }

        /** Closed by the app meanwhile, it is not missed. */
        private void broken(String why) {
            if (!closed) failed(why);
        }

        private void show() throws CameraAccessException {
            CaptureRequest.Builder request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            request.addTarget(preview);
            request.addTarget(images.getSurface());
            request.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
            camera.createCaptureSession(new SessionConfiguration(
                    SessionConfiguration.SESSION_REGULAR,
                    List.of(new OutputConfiguration(preview), new OutputConfiguration(images.getSurface())),
                    handler::post,
                    new CameraCaptureSession.StateCallback() {
                        @Override
                        public void onConfigured(CameraCaptureSession session) {
                            try {
                                session.setRepeatingRequest(request.build(), null, handler);
                            } catch (CameraAccessException | IllegalStateException error) {
                                broken(error.getMessage());
                            }
                        }

                        @Override
                        public void onConfigureFailed(CameraCaptureSession session) {
                            broken("it does not support this size");
                        }
                    }));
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
    }

    private static String backCamera(CameraManager manager) throws CameraAccessException {
        String[] cameras = manager.getCameraIdList();
        if (cameras.length == 0) throw new IllegalStateException("this phone has none");
        for (String one : cameras) {
            Integer facing = manager.getCameraCharacteristics(one).get(CameraCharacteristics.LENS_FACING);
            if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) return one;
        }
        return cameras[0];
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

    private static String decode(LuminanceSource source) {
        Map<DecodeHintType, Object> hints = Map.of(
                DecodeHintType.POSSIBLE_FORMATS, List.of(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER, true);
        try {
            return new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(source)), hints).getText();
        } catch (ReaderException error) {
            return null;
        }
    }

    private static native void nativeFound(long id, String text);

    private static native void nativeFailed(long id, String why);
}
