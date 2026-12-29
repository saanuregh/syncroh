// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The camera that reads an invite's code, as the native element `syncroh.scanner`: the event
//! `code` has the text of a code it sees, and `problem` says why it does not work.

use std::rc::Rc;

use dispatch2::{DispatchQueue, DispatchRetained};
use nsh_core::JsonValue;
use nsh_platform_ios::{ComponentContext, Components, NativeComponent};
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send};
#[allow(deprecated, reason = "the replacement needs iOS 17")]
use objc2_av_foundation::AVCaptureVideoOrientation;
use objc2_av_foundation::{
    AVCaptureConnection, AVCaptureDevice, AVCaptureDeviceInput, AVCaptureMetadataOutput,
    AVCaptureMetadataOutputObjectsDelegate, AVCaptureSession, AVCaptureVideoPreviewLayer,
    AVLayerVideoGravityResizeAspectFill, AVMediaTypeVideo, AVMetadataMachineReadableCodeObject,
    AVMetadataObject, AVMetadataObjectTypeQRCode,
};
use objc2_foundation::{NSArray, NSObject, NSObjectProtocol};
use objc2_ui_kit::UIView;

struct Scanner {
    view: Retained<Preview>,
    camera: Option<Camera>,
}

pub(crate) fn register(components: &Components) {
    components.register(
        crate::screens::SCANNER,
        Rc::new(|context| -> Box<dyn NativeComponent> { Box::new(Scanner::new(context)) }),
    );
}

impl Scanner {
    fn new(context: ComponentContext) -> Scanner {
        let main = MainThreadMarker::new().expect("views are made on the main thread");
        let camera = Camera::open(main, context.clone())
            .inspect_err(|problem| {
                context.emit("problem", JsonValue::String(problem.clone()));
            })
            .ok();
        Scanner {
            view: Preview::new(main, camera.as_ref().map(|camera| camera.session.0.clone())),
            camera,
        }
    }
}

impl NativeComponent for Scanner {
    fn view(&self) -> &UIView {
        &self.view
    }

    fn set_prop(&mut self, _name: &str, _value: Option<&JsonValue>) {}
}

impl Drop for Scanner {
    fn drop(&mut self) {
        if let Some(camera) = &self.camera {
            camera.run(false);
        }
    }
}

struct Camera {
    session: Session,
    /// The output does not keep it.
    _reader: Retained<Reader>,
    /// Starting and stopping wait for the camera, in this order.
    queue: DispatchRetained<DispatchQueue>,
}

#[derive(Clone)]
struct Session(Retained<AVCaptureSession>);

// SAFETY: Apple asks to start and stop a session on another thread than the main one, and it is
// not changed after it was made.
unsafe impl Send for Session {}

impl Session {
    fn run(&self, on: bool) {
        // SAFETY: documented functions of a session that is set up.
        unsafe {
            if on {
                self.0.startRunning();
            } else {
                self.0.stopRunning();
            }
        }
    }
}

impl Camera {
    /// Opens the camera on the back. The app asks for the permission before it shows this.
    fn open(main: MainThreadMarker, context: ComponentContext) -> Result<Camera, String> {
        let reader = Reader::new(main, context);
        // SAFETY: a session is set up as Apple's documentation shows: an input and an output that
        // it says it can take, and only then the kinds of codes, which the output must know.
        let session = unsafe {
            let video = AVMediaTypeVideo.ok_or("iOS has no camera")?;
            let device =
                AVCaptureDevice::defaultDeviceWithMediaType(video).ok_or("this phone has none")?;
            let input = AVCaptureDeviceInput::deviceInputWithDevice_error(&device)
                .map_err(|error| error.localizedDescription().to_string())?;
            let session = AVCaptureSession::new();
            let output = AVCaptureMetadataOutput::new();
            if !session.canAddInput(&input) || !session.canAddOutput(&output) {
                return Err("it is in use".to_owned());
            }
            session.addInput(&input);
            session.addOutput(&output);
            output.setMetadataObjectsDelegate_queue(
                Some(ProtocolObject::from_ref(&*reader)),
                Some(DispatchQueue::main()),
            );
            let known = output.availableMetadataObjectTypes();
            if !known.containsObject(AVMetadataObjectTypeQRCode) {
                return Err("it does not read codes".to_owned());
            }
            output
                .setMetadataObjectTypes(Some(&NSArray::from_slice(&[AVMetadataObjectTypeQRCode])));
            session
        };
        let camera = Camera {
            session: Session(session),
            _reader: reader,
            queue: DispatchQueue::new("syncroh-scanner", None),
        };
        camera.run(true);
        Ok(camera)
    }

    fn run(&self, on: bool) {
        let session = self.session.clone();
        self.queue.exec_async(move || session.run(on));
    }
}

define_class!(
    /// Hears which codes the camera sees.
    // SAFETY: `NSObject` has no rules for its subclasses, and this has no `Drop`.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = ComponentContext]
    struct Reader;

    // SAFETY: the protocol asks for nothing.
    unsafe impl NSObjectProtocol for Reader {}

    // SAFETY: the method has the types of the protocol, and is called on the main queue.
    unsafe impl AVCaptureMetadataOutputObjectsDelegate for Reader {
        #[unsafe(method(captureOutput:didOutputMetadataObjects:fromConnection:))]
        fn saw(
            &self,
            _output: &AVCaptureMetadataOutput,
            objects: &NSArray<AVMetadataObject>,
            _connection: &AVCaptureConnection,
        ) {
            for object in objects {
                let code = object.downcast_ref::<AVMetadataMachineReadableCodeObject>();
                // SAFETY: a documented property.
                if let Some(text) = code.and_then(|code| unsafe { code.stringValue() }) {
                    self.ivars()
                        .emit("code", JsonValue::String(text.to_string()));
                }
            }
        }
    }
);

impl Reader {
    fn new(main: MainThreadMarker, context: ComponentContext) -> Retained<Reader> {
        let this = Reader::alloc(main).set_ivars(context);
        // SAFETY: `NSObject`'s own initializer.
        unsafe { msg_send![super(this), init] }
    }
}

define_class!(
    /// Shows the camera's picture as large as the view.
    // SAFETY: `UIView` may have subclasses, and this has no `Drop`.
    #[unsafe(super(UIView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Option<Retained<AVCaptureVideoPreviewLayer>>]
    struct Preview;

    impl Preview {
        #[unsafe(method(layoutSubviews))]
        fn lay_out(&self) {
            // SAFETY: as every view's `layoutSubviews` does first.
            let () = unsafe { msg_send![super(self), layoutSubviews] };
            if let Some(picture) = self.ivars() {
                picture.setFrame(self.bounds());
                self.turn(picture);
            }
        }
    }
);

impl Preview {
    fn new(
        main: MainThreadMarker,
        session: Option<Retained<AVCaptureSession>>,
    ) -> Retained<Preview> {
        // SAFETY: a new layer for a session that is set up; the name is set when AVFoundation loads.
        let picture = session.map(|session| unsafe {
            let picture = AVCaptureVideoPreviewLayer::layerWithSession(&session);
            if let Some(fill) = AVLayerVideoGravityResizeAspectFill {
                picture.setVideoGravity(fill);
            }
            picture
        });
        let this = Preview::alloc(main).set_ivars(picture.clone());
        // SAFETY: `UIView`'s own initializer.
        let this: Retained<Preview> = unsafe { msg_send![super(this), init] };
        if let Some(picture) = picture {
            this.layer().addSublayer(&picture);
        }
        this
    }

    /// Turns the picture with the app, whose layout changes then.
    fn turn(&self, picture: &AVCaptureVideoPreviewLayer) {
        let scene = self.window().and_then(|window| window.windowScene());
        // SAFETY: documented properties of the layer's connection.
        unsafe {
            let (Some(scene), Some(connection)) = (scene, picture.connection()) else {
                return;
            };
            #[allow(deprecated, reason = "the replacement needs iOS 17")]
            if connection.isVideoOrientationSupported() {
                // Both name the four sides with the same numbers.
                let side = scene.interfaceOrientation().0;
                if (1..=4).contains(&side) {
                    connection.setVideoOrientation(AVCaptureVideoOrientation(side));
                }
            }
        }
    }
}
