
export default function handler(req, res) {
  res.status(200).json({
    status: "success",
    message: "Cloud4Green Workforce backend is running!"
  });
}
